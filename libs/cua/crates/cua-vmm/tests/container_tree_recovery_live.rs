// SPDX-License-Identifier: MIT
//! Opt-in secure tree recovery test. Use a disposable Docker engine with
//! nftables and a throwaway CUA_HOME. CUA_TEST_IMAGE must name a loaded
//! Linux image with /bin/sh, cat and sleep.
#![cfg(feature = "container")]

use std::process::Command;

use cua_vmm::container::{ContainerConfig, ContainerRuntime, egress::tree_network, home_tag};
use cua_vmm::network::{Mode, hold_mode};
use cua_vmm::{ImageSource, Runtime, StartSpec};

fn docker(engine: &str, args: &[&str]) -> String {
    let output = Command::new("docker")
        .args(["--host", engine])
        .args(args)
        .output()
        .expect("docker CLI");
    assert!(
        output.status.success(),
        "Docker command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a disposable Docker engine with nftables"]
async fn stopped_member_keeps_its_tree_and_resumes_after_bridge_loss() {
    let home = std::env::var("CUA_HOME").expect("set CUA_HOME to a temporary directory");
    assert!(!home.ends_with("/.cua"), "never use the real Cua home");
    let engine = std::env::var("CUA_TEST_ENGINE").expect("set a disposable Docker URI");
    let image = std::env::var("CUA_TEST_IMAGE").expect("set a loaded fixture image");
    let _secure = hold_mode(Mode::Secure);
    let runtime = ContainerRuntime::connect(ContainerConfig {
        endpoint: Some(engine.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    let tree = format!("tree-recovery-{}", std::process::id());
    let sibling = format!("{tree}-sibling");
    let network = tree_network(&home_tag(), &tree);
    for name in [&tree, &sibling] {
        let mut spec = StartSpec::new(
            name,
            ImageSource::Oci {
                reference: image.clone(),
            },
        )
        .command(["sleep", "300"]);
        spec.tree = Some(tree.clone());
        spec.container_runtime = Some("runc".into());
        runtime.start(&spec).await.unwrap();
    }
    let id = docker(&engine, &["inspect", "--format", "{{.Id}}", &tree]);
    docker(
        &engine,
        &["exec", &tree, "sh", "-c", "echo kept > /tmp/tree-marker"],
    );
    runtime.stop(&tree).await.unwrap();
    runtime.delete(&sibling).await.unwrap();
    let old_network = docker(
        &engine,
        &["network", "inspect", "--format", "{{.Id}}", &network],
    );

    for recreate_bridge in [false, true] {
        docker(&engine, &["network", "rm", &network]);
        if recreate_bridge {
            docker(
                &engine,
                &[
                    "network",
                    "create",
                    "--driver",
                    "bridge",
                    "--opt",
                    "com.docker.network.bridge.enable_icc=true",
                    "--label",
                    &format!("ai.cua.tree={tree}"),
                    "--label",
                    &format!("ai.cua.home={}", home_tag()),
                    &network,
                ],
            );
        }
        runtime.resume(&tree).await.unwrap();
        assert_eq!(
            docker(&engine, &["inspect", "--format", "{{.Id}}", &tree]),
            id
        );
        assert_eq!(
            docker(&engine, &["exec", &tree, "cat", "/tmp/tree-marker"]),
            "kept"
        );
        assert_ne!(
            docker(
                &engine,
                &["network", "inspect", "--format", "{{.Id}}", &network]
            ),
            old_network
        );
        runtime.stop(&tree).await.unwrap();
    }
    runtime.delete(&tree).await.unwrap();
}
