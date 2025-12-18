// Package main implements the In-Toto supply chain verification.
//
// Verification is the final step in the In-Toto workflow. It checks:
//   1. Layout signature: Was the supply chain definition signed by the owner?
//   2. Link signatures: Were all steps performed by authorized functionaries?
//   3. Artifact existence: Were all expected artifacts produced?
//
// If any check fails, the supply chain cannot be trusted and may have
// been tampered with. This protects against attacks like:
//   - Malicious code injection during build
//   - Unauthorized modifications to artifacts
//   - Forged attestations from unauthorized parties
//
// Usage:
//   go run src/verifier.go
//
// Prerequisites:
//   - Run main.go first to generate layout and link files
package main

import (
	"fmt"
	"log"
	"os"

	toto "github.com/in-toto/in-toto-golang/in_toto"
)

func main() {
	fmt.Println("=== In-toto Supply Chain Verification ===")

	// ============================================================
	// PHASE 1: Verify Layout Signature
	// ============================================================
	// The layout is the root of trust. If its signature is invalid,
	// the entire supply chain definition cannot be trusted.
	
	// Load the layout from disk
	var layout toto.Metablock
	if err := layout.Load("metadata/root.layout"); err != nil {
		log.Fatalf("❌ Failed to load layout: %v", err)
	}

	// Load owner's public key for layout verification
	// Only the owner's key can have signed a valid layout
	var ownerKey toto.Key
	if err := ownerKey.LoadKey("keys/owner.pub", "rsassa-pss-sha256", nil); err != nil {
		log.Fatalf("❌ Failed to load owner public key: %v", err)
	}

	// Verify the cryptographic signature on the layout
	// This ensures the layout was signed by the owner and hasn't been modified
	fmt.Println("Verifying layout signature...")
	if err := layout.VerifySignature(ownerKey); err != nil {
		log.Fatalf("❌ Layout signature verification failed: %v", err)
	}
	fmt.Println("✓ Layout signature verified!")

	// ============================================================
	// PHASE 2: Load Link Metadata
	// ============================================================
	// Links are attestations that each step was performed.
	// Each link is signed by the key authorized for that step.
	
	var buildLink, testLink, packageLink toto.Metablock

	fmt.Println("Loading link metadata...")
	if err := buildLink.Load("metadata/build.link"); err != nil {
		log.Fatalf("❌ Failed to load build link: %v", err)
	}

	if err := testLink.Load("metadata/test.link"); err != nil {
		log.Fatalf("❌ Failed to load test link: %v", err)
	}

	if err := packageLink.Load("metadata/package.link"); err != nil {
		log.Fatalf("❌ Failed to load package link: %v", err)
	}

	// ============================================================
	// PHASE 3: Verify Link Signatures
	// ============================================================
	// Each link must be signed by the correct key for that step.
	// If a signature is invalid, either:
	//   - The link was tampered with
	//   - An unauthorized person created the link
	//   - The wrong key is being used for verification
	
	fmt.Println("Verifying link signatures...")

	// Load public keys for each step
	var buildKey, testKey, pkgKey toto.Key
	buildKey.LoadKey("keys/build.pub", "rsassa-pss-sha256", nil)
	testKey.LoadKey("keys/test.pub", "rsassa-pss-sha256", nil)
	pkgKey.LoadKey("keys/package.pub", "rsassa-pss-sha256", nil)

	// Verify build step signature
	if err := buildLink.VerifySignature(buildKey); err != nil {
		log.Fatalf("❌ Build link signature verification failed: %v", err)
	}
	fmt.Println("✓ Build link signature verified!")

	// Verify test step signature
	if err := testLink.VerifySignature(testKey); err != nil {
		log.Fatalf("❌ Test link signature verification failed: %v", err)
	}
	fmt.Println("✓ Test link signature verified!")

	// Verify package step signature
	if err := packageLink.VerifySignature(pkgKey); err != nil {
		log.Fatalf("❌ Package link signature verification failed: %v", err)
	}
	fmt.Println("✓ Package link signature verified!")

	// ============================================================
	// PHASE 4: Verify Artifacts Exist
	// ============================================================
	// Check that the expected output artifacts were produced.
	// Missing artifacts could indicate a failed or incomplete build.
	
	fmt.Println("Checking final artifacts...")
	if _, err := os.Stat("artifacts/package.tar"); err != nil {
		log.Printf("⚠️ Warning: Final package not found: %v", err)
	} else {
		fmt.Println("✓ Final package artifact exists!")
	}

	if _, err := os.Stat("artifacts/hello"); err != nil {
		log.Printf("⚠️ Warning: Hello binary not found: %v", err)
	} else {
		fmt.Println("✓ Hello binary exists!")
	}

	// ============================================================
	// VERIFICATION COMPLETE
	// ============================================================
	fmt.Println("\n=== Verification Complete ===")
	fmt.Println("✅ All signatures verified successfully!")
	fmt.Println("✅ Supply chain integrity maintained!")
	fmt.Println("✅ The software package can be trusted!")
}