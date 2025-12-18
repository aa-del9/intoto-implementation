# In-Toto Supply Chain Security Demo

This project demonstrates a complete in-toto supply chain security implementation using Go. It shows how to create a secure software supply chain with cryptographic verification of each step.

## What is In-Toto?

In-toto is a framework to protect the software supply chain integrity. It ensures that:
- Each step of software creation is authenticated
- Software artifacts are not tampered with
- The final product can be verified against the original plan

## Project Structure

```
.
├── main.go              # Main supply chain execution
├── src/verifier.go      # Supply chain verification
├── demo.sh             # Complete demo script
├── generate-keys.sh    # Key generation script
├── keys/               # Cryptographic keys
├── metadata/           # Signed metadata files
└── artifacts/          # Build artifacts
```

## Demo Workflow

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
ok      github.com/faizan-exe/intoto-implementation/artifacts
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

- Go 1.25+
- github.com/in-toto/in-toto-golang
- OpenSSL (for key generation)

## Use Cases

This demo illustrates protection against:
- **Malicious code injection** during build
- **Unauthorized changes** to source code
- **Supply chain attacks** between steps
- **Tampering** with final artifacts

## Paper Link

- https://www.usenix.org/system/files/sec19-torres-arias.pdf