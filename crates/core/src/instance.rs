use anyhow::{Context, Result, anyhow};
use single_instance::SingleInstance;

#[cfg(target_os = "macos")]
use crate::identity;

pub(crate) struct InstanceGuard {
    _instance: SingleInstance,
}

impl InstanceGuard {
    pub(crate) fn acquire() -> Result<Self> {
        let name = instance_name()?;
        let instance = SingleInstance::new(&name).context("failed to create the instance lock")?;
        if !instance.is_single() {
            return Err(anyhow!("another Pal2Pal instance is already running"));
        }
        Ok(Self {
            _instance: instance,
        })
    }

    #[cfg(test)]
    fn acquire_named(name: &str) -> Result<Self> {
        let instance = SingleInstance::new(name).context("failed to create the instance lock")?;
        if !instance.is_single() {
            return Err(anyhow!("another Pal2Pal instance is already running"));
        }
        Ok(Self {
            _instance: instance,
        })
    }
}

#[cfg(target_os = "macos")]
fn instance_name() -> Result<String> {
    let path = identity::app_data_dir()?.join("pal2pal.instance");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("instance lock path has no parent"))?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create {}", parent.display()))?;
    Ok(path.to_string_lossy().into_owned())
}

#[cfg(not(target_os = "macos"))]
fn instance_name() -> Result<String> {
    Ok("pal2pal".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_is_held_until_the_guard_is_dropped() {
        let unique = format!("pal2pal-test-{}", std::process::id());
        #[cfg(target_os = "macos")]
        let name = {
            let path = std::env::temp_dir().join(format!("{unique}.lock"));
            path.to_string_lossy().into_owned()
        };
        #[cfg(not(target_os = "macos"))]
        let name = unique;

        let guard = InstanceGuard::acquire_named(&name).unwrap();
        assert!(InstanceGuard::acquire_named(&name).is_err());
        drop(guard);
        let guard = InstanceGuard::acquire_named(&name).unwrap();
        drop(guard);

        #[cfg(target_os = "macos")]
        std::fs::remove_file(name).unwrap();
    }
}
