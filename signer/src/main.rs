use ed25519_compact::KeyPair;
use std::{env, fs, path::Path};

fn main() {
    if let Err(error) = run() {
        eprintln!("signer: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let keys_dir = args.next().ok_or("usage: signer <keys_dir> <file>...")?;
    let files: Vec<_> = args.collect();

    if files.is_empty() {
        return Err("usage: signer <keys_dir> <file>...".into());
    }

    let keys_dir = Path::new(&keys_dir);
    let secret_path = keys_dir.join("signing.key");
    let public_path = keys_dir.join("public.key");

    let keypair = if secret_path.exists() {
        let secret = fs::read(&secret_path)?;
        let secret = ed25519_compact::SecretKey::from_slice(&secret)?;
        // Derive the public key from the secret key and refresh public.key,
        // so a mismatched or edited public.key can never be embedded.
        let pk = secret.public_key();
        fs::write(&public_path, pk.to_vec())?;
        KeyPair { pk, sk: secret }
    } else {
        fs::create_dir_all(keys_dir)?;
        let keypair = KeyPair::generate();
        fs::write(&secret_path, keypair.sk.to_vec())?;
        fs::write(&public_path, keypair.pk.to_vec())?;
        keypair
    };

    for file in files {
        let bytes = fs::read(&file)?;
        let signature = keypair.sk.sign(&bytes, None);
        let mut signature_path = file.clone();
        signature_path.push(".sig");
        fs::write(signature_path, signature.to_vec())?;
        println!("signed {}", Path::new(&file).display());
    }

    Ok(())
}
