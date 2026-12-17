//! Exercise Docker's real stopped-endpoint behavior, including network ID replacement.
//! Run on a disposable Linux Docker host with nft access, with a temporary CUA_HOME and CUA_TEST_ENGINE.
#![cfg(all(feature = "container", target_os = "linux"))]

use cua_vmm::container::{ContainerConfig, ContainerRuntime};
use cua_vmm::network::{Mode, hold_mode};
use cua_vmm::{ImageSource, Runtime, StartSpec};
use std::process::Command;

struct Guest {
    engine: String,
    name: String,
    network: String,
}

impl Drop for Guest {
    fn drop(&mut self) {
        for args in [["rm", "-f", &self.name], ["network", "rm", &self.network]] {
            if !args[2].is_empty() {
                let _ = Command::new("docker")
                    .args(["--host", &self.engine])
                    .args(args)
                    .output();
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs a disposable Docker engine"]
async fn resume_reattaches_the_original_guest_after_bridge_loss() {
    let home = std::env::var("CUA_HOME").unwrap();
    assert!(!home.is_empty() && !home.ends_with("/.cua"));
    let engine = std::env::var("CUA_TEST_ENGINE").unwrap();
    let _secure = hold_mode(Mode::Secure);
    let rt = ContainerRuntime::connect(ContainerConfig {
        endpoint: Some(engine.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    let name = format!("cua-resume-{}", std::process::id());
    assert!(matches!(
        rt.status(&name).await,
        Err(cua_vmm::VmmError::NotFound(_))
    ));
    let mut guest = Guest {
        engine,
        name: name.clone(),
        network: String::new(),
    };
    let mut spec = StartSpec::new(
        &name,
        ImageSource::Oci {
            reference: std::env::var("CUA_TEST_IMAGE").unwrap_or_else(|_| "alpine:3.20".into()),
        },
    )
    .command(["sh", "-c", "echo boot >> /proof; exec sleep 300"]);
    spec.container_runtime = Some("runc".into());
    rt.start(&spec).await.unwrap();
    let before = rt.docker().inspect_container(&name, None).await.unwrap();
    let networks = before.network_settings.unwrap().networks.unwrap();
    assert_eq!(networks.len(), 1);
    let (network, original) = networks.into_iter().next().unwrap();
    assert!(network.starts_with("cua-t-"));
    guest.network = network.clone();
    rt.stop(&name).await.unwrap();
    rt.docker().remove_network(&network).await.unwrap();
    rt.resume(&name).await.unwrap();
    let after = rt.docker().inspect_container(&name, None).await.unwrap();
    assert_eq!(before.id, after.id);
    let networks = after.network_settings.unwrap().networks.unwrap();
    assert_eq!(networks.len(), 1);
    let restored = &networks[&network];
    assert_ne!(original.network_id, restored.network_id);
    // Docker can allocate a new address on reconnect. Policy must be in
    // effect for the actual running endpoint, including after that change.
    let mac = restored.mac_address.as_deref().unwrap();
    assert!(!mac.is_empty());
    let table = cua_vmm::egress::engine_table(mac);
    let rules = Command::new("nft")
        .args(["list", "table", "inet", &table])
        .output()
        .unwrap();
    assert!(rules.status.success());
    assert!(
        String::from_utf8_lossy(&rules.stdout).contains(&format!("ether saddr {mac} jump verdict"))
    );
    assert_eq!(original.aliases, restored.aliases);
    // The restored endpoint must also survive a normal stop and a
    // subsequent resume with the replacement bridge still in place.
    rt.stop(&name).await.unwrap();
    rt.resume(&name).await.unwrap();
    assert_eq!(
        rt.docker().inspect_container(&name, None).await.unwrap().id,
        before.id
    );
    let proof = Command::new("docker")
        .args(["--host", &guest.engine, "exec", &name, "cat", "/proof"])
        .output()
        .unwrap();
    assert_eq!(proof.stdout, b"boot\nboot\nboot\n");
    rt.delete(&name).await.unwrap();
}
