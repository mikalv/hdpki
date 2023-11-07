# hdssh (Rust)

This crate provides hierarchical deterministic SSH key derivation utilities and a
companion CLI for working with master seeds.

## CLI usage

The `hdssh` binary ships with this crate and supports generating new master
seeds as well as deriving OpenSSH-formatted key material.

```shell
# Generate a new master seed and write it to master.seed (base64 encoded)
cargo run --bin hdssh -- master --output master.seed

# Create a BIP-39 mnemonic and print it alongside the seed
cargo run --bin hdssh -- master --bip39

# Derive a key for a canonical HD path, writing private and public material
cargo run --bin hdssh -- derive \
  -m master.seed \
  -p m/ssh/user:alice/example.com/bastion/1700000000 \
  -o id_ed25519 \
  -A id_ed25519.pub
```

By default the CLI uses the canonical path as the comment appended to both the
private key and authorized key output. Supply `--comment` (or `-c`) to override this
behaviour. The master seed loader accepts either base64 or hexadecimal-encoded
seed files, ignoring blank lines and lines that start with `#`.

To bypass strict path validation (for example when experimenting with alternative
path layouts), add `--raw-path` (or `-r`). The command will emit a warning and
derive keys using the literal path string.
