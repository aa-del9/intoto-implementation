# In-Toto Supply Chain Security Demo

A comprehensive demonstration of In-Toto supply chain security with a **web-based GUI dashboard**. This project shows how cryptographic attestations protect software builds from tampering.

## 🌟 Features

- **Web Dashboard**: Modern, interactive GUI for visualizing the supply chain
- **Pipeline Execution**: Build, test, and package steps with signed attestations
- **Verification**: Cryptographic signature verification of all steps
- **Tamper Detection Demo**: Simulate attacks to see how In-Toto detects tampering
- **Cross-Platform**: Works on Windows, macOS, and Linux

## What is In-Toto?

In-toto is a framework to protect the software supply chain integrity. It ensures that:

- Each step of software creation is authenticated
- Software artifacts are not tampered with
- The final product can be verified against the original plan

## Project Structure

```
.
├── cmd/
│   └── server/           # Web server with GUI dashboard
│       ├── main.go       # Server implementation
│       └── static/       # HTML/CSS/JS assets
├── pkg/
│   ├── supplychain/      # Supply chain execution logic
│   ├── verifier/         # Verification logic
│   └── tamper/           # Tamper simulation for demos
├── main.go               # CLI supply chain execution
├── src/verifier.go       # CLI verification
├── start-server.bat      # Windows server startup script
├── generate-keys.bat     # Windows key generation script
├── demo.sh               # Linux/macOS demo script
├── generate-keys.sh      # Linux/macOS key generation
├── keys/                 # Cryptographic keys (generated)
├── metadata/             # Signed metadata files
└── artifacts/            # Build artifacts
```

## 🚀 Quick Start (Web Dashboard)

### Windows

```batch
# Option 1: Double-click start-server.bat

# Option 2: Command line
start-server.bat
```

### Linux/macOS

```bash
# Generate keys first
./generate-keys.sh

# Run the web dashboard
go run ./cmd/server
```

Then open **http://localhost:8080** in your browser.

## Web Dashboard Features

1. **Pipeline Panel**: Execute build → test → package pipeline with visual progress
2. **Verification Panel**: Check cryptographic integrity of all steps
3. **Tamper Simulation**:
   - Modify compiled binary
   - Inject backdoor into source
   - Corrupt distribution package
   - Forge attestation metadata
4. **Activity Log**: Real-time logging of all operations

## CLI Demo (Original)

### 1. Key Generation

The demo uses RSA key pairs for signing:

- **Owner key**: Signs the layout (supply chain definition)
- **Build key**: Signs the build step
- **Test key**: Signs the test step
- **Package key**: Signs the package step

### 2. Supply Chain Execution (main.go)

1. **Layout Creation**: Defines the supply chain with required steps and authorized keys
2. **Build Step**: Compiles a simple "Hello World" Go program
3. **Test Step**: Runs unit tests on the code
4. **Package Step**: Creates a tar archive of the final binary
5. **Signing**: Each step is cryptographically signed

### 3. Verification (verifier.go)

1. **Layout Verification**: Validates the layout signature using owner's public key
2. **Step Verification**: Validates each step's signature using respective public keys
3. **Artifact Checking**: Ensures expected artifacts exist

## Running the Demo

### First Time Setup

```bash
# Generate the cryptographic keys
./generate-keys.sh
```

### Quick Demo (Recommended for presentation)

```bash
./demo.sh
```

### Step by Step

```bash
# 1. Run the supply chain
go run main.go

# 2. Verify the supply chain
go run src/verifier.go
```

### Cleanup

```bash
# Clean generated artifacts (optional)
rm -rf artifacts/* metadata/*
```

## Expected Output

### Supply Chain Execution

```
=== Creating layout ===
=== Running build step ===
=== Running test step ===
ok      github.com/aa-del9/intoto-implementation/artifacts
=== Running package step ===
artifacts/hello
Done! Now run: go run src/verifier.go
```

### Verification

```
=== In-toto Supply Chain Verification ===
Verifying layout signature...
✓ Layout signature verified!
Loading link metadata...
Verifying link signatures...
✓ Build link signature verified!
✓ Test link signature verified!
✓ Package link signature verified!
Checking final artifacts...
✓ Final package artifact exists!
✓ Hello binary exists!

=== Verification Complete ===
✅ All signatures verified successfully!
✅ Supply chain integrity maintained!
✅ The software package can be trusted!
```

## Key Security Features Demonstrated

1. **Cryptographic Signing**: Every step is signed with private keys
2. **Verification**: Public keys verify the authenticity of each step
3. **Tampering Detection**: Any modification to artifacts or metadata will be detected
4. **Authorization**: Only authorized keys can sign specific steps
5. **Audit Trail**: Complete record of who did what and when

## Files Generated

- `metadata/root.layout`: The signed supply chain layout
- `metadata/build.link`: Signed metadata for build step
- `metadata/test.link`: Signed metadata for test step
- `metadata/package.link`: Signed metadata for package step
- `artifacts/hello`: The compiled binary
- `artifacts/package.tar`: The final packaged software

## Dependencies

- Go 1.21+
- github.com/in-toto/in-toto-golang
- OpenSSL (for key generation)

## How Tamper Detection Works

When you simulate tampering in the dashboard:

1. **Binary Tampering**: Modifies the compiled `hello` executable by appending bytes
2. **Source Tampering**: Injects "backdoor" code into `hello.go`
3. **Package Tampering**: Corrupts the `package.tar` archive
4. **Metadata Tampering**: Modifies signed link files

After tampering, running verification will **fail** because:

- The artifact hashes no longer match what was recorded during signing
- The cryptographic signatures become invalid
- In-Toto detects that the supply chain was compromised

This demonstrates real-world supply chain attacks like:

- SolarWinds (compromised build system)
- CodeCov (modified distribution script)
- event-stream (malicious code injection)

## Use Cases

This demo illustrates protection against:

- **Malicious code injection** during build
- **Unauthorized changes** to source code
- **Supply chain attacks** between steps
- **Tampering** with final artifacts

## Paper Link

- https://www.usenix.org/system/files/sec19-torres-arias.pdf
