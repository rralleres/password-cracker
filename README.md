# Password-Cracker 🦀

A high-performance, multi-threaded password hash cracker written in Rust. This tool leverages the power of all CPU cores to perform dictionary attacks with support for multiple hashing algorithms, salting, and common mutation rules.

## ✨ Features

- **Parallel Execution:** Uses the [Rayon](https://github.com/rayon-rs/rayon) library to saturate all available CPU cores.
- **Multi-Algorithm Support:** MD5, SHA-1, SHA-256, SHA-512, SHA-3, BLAKE2b, BLAKE3, RIPEMD-160, and Whirlpool.
- **Rule-Based Mutations:** Automatic capitalization, basic leetspeak, and common suffix appending (e.g., `123`, `!`).
- **Memory Efficient:** Processes large dictionary files by splitting raw byte buffers rather than allocating millions of Strings.

---

## 🚀 Installation

1. **Install Rust:** [rustup.rs](https://rustup.rs/)
2. **Clone & Build:**
```
git clone [https://github.com/rralleres/password-cracker.git](https://github.com/rralleres/password-cracker.git)
cd password-cracker
cargo build --release
```

## 🛠 Usage & Examples

The tool uses a flexible CLI interface. You can specify the hash, the wordlist, and optional flags for salts or rules.

1. **Basic SHA-256 Crack**
Search for a standard SHA-256 hash using a local dictionary:

```
./target/release/password-cracker --target 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 --dictionary rockyou.txt
```

2. **Using Rules (Mutations)**
Try variations like Password123, p4ssword, and Admin! for every entry in the file:

```
./target/release/password-cracker -t <hash> -d rockyou.txt --rules --verbose
```

3. **Salted MD5 Crack**
Specify the algorithm and a salt. This will hash password + mysalt:

```
./target/release/password-cracker -t 7a18774f9d06810a996f8a8463991823 -d passwords.txt -a md5 -s "mysalt"
```

4. **High-Security Algorithms (SHA-3 / BLAKE3)**

```
./target/release/password-cracker -t <blake3_hash> -d dictionary.txt -a blake3
```

## ⚡ Performance Tips

To achieve the highest Hashes Per Second (H/s), keep the following in mind:

Release Mode: Never run benchmarks in debug mode. Always use --release.

CPU Instructions: Enable hardware-accelerated instructions (like SHA-NI or AVX2) by compiling for your specific CPU architecture:

```
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

I/O Overhead: When using --verbose, the program updates the console every 1 million attempts. If you are on a very slow terminal (like some IDE built-in consoles), this may slightly slow down the execution.

## ⚖️ Disclaimer
For Educational and Authorized Security Testing Only.

This software is provided "as is" without warranty of any kind. You are solely responsible for your actions. Unauthorized access to computer systems is illegal. This tool must only be used against hashes you have explicit, written permission to test or for research purposes on your own data.

The author does not condone or support any illegal activities.

## 📝 License
This project is licensed under the MIT License.