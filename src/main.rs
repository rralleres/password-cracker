use clap::{Parser, ValueEnum};
use rayon::prelude::*;
use std::fs;
use std::process::exit;
use std::time::Instant;

// Hashing Traits
use sha2::Digest;
// Algorithms
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use sha3::Sha3_256;
use whirlpool::Whirlpool;
use ripemd::Ripemd160;
use blake2::Blake2b512;

#[derive(Parser, Debug)]
#[command(author, version, about = "Ultimate Parallel Cracker")]
struct Args {
    #[arg(short = 't', long)]
    target: String,

    #[arg(short, long)]
    dictionary: String,

    #[arg(short, long)]
    salt: Option<String>,

    #[arg(short, long, value_enum, default_value_t = HashAlgo::Sha256)]
    algo: HashAlgo,

    /// Enable common mutations (Suffixes like 123, !, etc.)
    #[arg(short, long)]
    rules: bool,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum, Debug)]
enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Sha3,
    Whirlpool,
    Ripemd160,
    Blake2b,
    Blake3,
}

// Define some common suffixes
const COMMON_SUFFIXES: &[&str] = &["", "1", "123", "!", "2024", "2025", "2026", "!!", "01"];

fn main() {
    let args = Args::parse();

    let target_bytes = match hex::decode(&args.target) {
        Ok(bytes) => bytes,
        Err(_) => {
            eprintln!("Error: Invalid hex string.");
            exit(1);
        }
    };

    println!("--- Starting Cracker ---");
    println!("Algorithm: {:?}", args.algo);

    let data = fs::read(&args.dictionary).expect("Failed to read dictionary file");
    let lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    
    let start_time = Instant::now();

    let result = lines.into_par_iter().find_map_any(|password_bytes| {
        let base_pw = password_bytes.strip_suffix(b"\r").unwrap_or(password_bytes);
        let salt_bytes = args.salt.as_deref().unwrap_or("").as_bytes();
        let base_str = String::from_utf8_lossy(base_pw).to_string();

        if args.rules {
            let base_variations = [
                base_str.clone(),
                capitalize(&base_str),
                to_l33t(&base_str),
                capitalize(&to_l33t(&base_str)),
            ];

            for base in &base_variations {
                for suffix in COMMON_SUFFIXES {
                    let mut candidate = String::with_capacity(base.len() + suffix.len());
                    candidate.push_str(base);
                    candidate.push_str(suffix);
                    
                    if check_hash(args.algo, candidate.as_bytes(), salt_bytes, &target_bytes) {
                        return Some(candidate);
                    }
                }
            }
            None
        } else {
            if check_hash(args.algo, base_pw, salt_bytes, &target_bytes) {
                Some(base_str)
            } else {
                None
            }
        }
    });

    let duration = start_time.elapsed();

    match result {
        Some(found) => {
            println!("\n[SUCCESS] Hash matched!");
            println!("Password: {}", found);
        }
        None => println!("\n[FAILURE] No match found in dictionary."),
    }
    
    println!("Time taken: {:?}", duration);
}

// Helper for capitalization
fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}

fn check_hash(algo: HashAlgo, pw: &[u8], salt: &[u8], target: &[u8]) -> bool {
    match algo {
        HashAlgo::Md5 => compare::<Md5>(pw, salt, target),
        HashAlgo::Sha1 => compare::<Sha1>(pw, salt, target),
        HashAlgo::Sha256 => compare::<Sha256>(pw, salt, target),
        HashAlgo::Sha512 => compare::<Sha512>(pw, salt, target),
        HashAlgo::Sha3 => compare::<Sha3_256>(pw, salt, target),
        HashAlgo::Whirlpool => compare::<Whirlpool>(pw, salt, target),
        HashAlgo::Ripemd160 => compare::<Ripemd160>(pw, salt, target),
        HashAlgo::Blake2b => compare::<Blake2b512>(pw, salt, target),
        HashAlgo::Blake3 => {
            let mut h = blake3::Hasher::new();
            h.update(pw);
            h.update(salt);
            let res = h.finalize();
            res.as_bytes().len() == target.len() && res.as_bytes() == target
        }
    }
}

fn to_l33t(s: &str) -> String {
    s.chars().map(|c| match c.to_ascii_lowercase() {
        'a' => '4',
        'e' => '3',
        'i' | 'l' => '1',
        'o' => '0',
        's' => '5',
        't' => '7',
        _ => c,
    }).collect()
}

// Generic helper for all standard Rust Crypto algorithms
fn compare<D: Digest>(password: &[u8], salt: &[u8], target: &[u8]) -> bool {
    let mut hasher = D::new();
    hasher.update(password);
    hasher.update(salt);
    let result = hasher.finalize();
    
    // Only compare if the hash lengths actually match
    result.len() == target.len() && result.as_slice() == target
}