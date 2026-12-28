//! Throwaway certificates, made fresh for every run.

use std::{fs, path::Path};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

pub fn write(dir: &Path, hosts: &[&str]) -> anyhow::Result<()> {
    fs::create_dir_all(dir)?;
    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::new([])?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "evapod lab");
    fs::write(dir.join("ca.pem"), ca.self_signed(&ca_key)?.pem())?;
    let issuer = Issuer::new(ca, ca_key);
    for host in hosts {
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new([host.to_string()])?.signed_by(&key, &issuer)?;
        fs::write(dir.join(format!("{host}.pem")), cert.pem())?;
        write_private(&dir.join(format!("{host}.key")), &key.serialize_pem())?;
    }
    Ok(())
}

fn write_private(path: &Path, text: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}
