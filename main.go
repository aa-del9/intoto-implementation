// Package main demonstrates a complete In-Toto supply chain execution.
//
// In-Toto is a framework for securing the software supply chain. This program
// creates a cryptographically signed attestation of each build step:
//   1. Layout: Defines the expected supply chain structure
//   2. Build: Compiles source code into a binary
//   3. Test: Runs unit tests
//   4. Package: Creates a distribution archive
//
// Each step produces a signed "link" file that can later be verified
// to ensure no tampering occurred.
//
// Usage:
//   go run main.go
//
// Prerequisites:
//   - RSA keys must be generated first (run generate-keys.sh or generate-keys.bat)
package main

import (
	"fmt"
	"os"
	"os/exec"
	"time"
	toto "github.com/in-toto/in-toto-golang/in_toto"
)

// Write creates a file with the given content.
// This helper function is used to generate source files during the supply chain.
func Write(filename, content string) error {
	return os.WriteFile(filename, []byte(content), 0644)
}

// Run executes a command in the specified directory.
// It pipes stdout and stderr to the console for visibility.
func Run(dir, command string, args ...string) error {
	cmd := exec.Command(command, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func main() {
	fmt.Println("=== Creating layout ===")

	// STEP 1: Load public keys for authorized functionaries
	// These keys identify WHO is allowed to perform each step in the supply chain.
	// In a real scenario, each developer/CI system would have their own key pair.
	var buildPub, testPub, packagePub toto.Key
	buildPub.LoadKey("keys/build.pub", "rsassa-pss-sha256", nil)
	testPub.LoadKey("keys/test.pub", "rsassa-pss-sha256", nil)
	packagePub.LoadKey("keys/package.pub", "rsassa-pss-sha256", nil)

	// Create a map of key identifiers to key objects
	// This will be embedded in the layout to define authorized signers
	keys := map[string]toto.Key{
		"build":   buildPub,
		"test":    testPub,
		"package": packagePub,
	}

	// STEP 2: Create the Layout (Supply Chain Definition)
	// The layout is the "root of trust" - it defines:
	//   - What steps must be performed
	//   - Who is authorized to perform each step
	//   - When the layout expires
	layout := toto.Metablock{
		Signed: toto.Layout{
			Type:    "layout",
			Expires: time.Now().Add(24 * time.Hour).Format("2006-01-02T15:04:05Z"),
			Keys:    keys,
			Steps: []toto.Step{
				{
					PubKeys: []string{"build"}, // Build step must be signed by build key
				},
				{
					PubKeys: []string{"test"}, // Test step must be signed by test key
				},
				{
					PubKeys: []string{"package"}, // Package step must be signed by package key
				},
			},
		},
	}

	// STEP 3: Sign the Layout with Owner's Private Key
	// The owner key is the ultimate authority. By signing the layout,
	// the project owner vouches for the entire supply chain definition.
	var ownerKey toto.Key
	ownerKey.LoadKey("keys/owner", "rsassa-pss-sha256", nil)
	layout.Sign(ownerKey)
	layout.Dump("metadata/root.layout")

	// ============================================================
	// STEP 4: BUILD STEP - Compile the source code
	// ============================================================
	fmt.Println("=== Running build step ===")
	
	// Create a simple Go source file
	Write("artifacts/hello.go", `package main
import "fmt"
func main(){ fmt.Println("Hello Secure World!") }`)
	
	// Compile the source code
	Run("artifacts", "go", "build", "hello.go")

	// Create a signed attestation (link) for this step
	// The link proves that someone with the build key performed this step
	var buildLink toto.Metablock
	buildLink.Signed = toto.Link{
		Type: "link",
		Name: "build",
	}
	var buildKey toto.Key
	buildKey.LoadKey("keys/build", "rsassa-pss-sha256", nil)
	buildLink.Sign(buildKey)
	buildLink.Dump("metadata/build.link")

	// ============================================================
	// STEP 5: TEST STEP - Run unit tests
	// ============================================================
	fmt.Println("=== Running test step ===")
	
	// Create a simple test file
	Write("artifacts/hello_test.go", `package main
import "testing"
func TestX(t *testing.T) {}`)

	// Run the tests
	Run("artifacts", "go", "test", "./")
	
	// Create a signed attestation for the test step
	var testLink toto.Metablock
	testLink.Signed = toto.Link{
		Type: "link",
		Name: "test",
	}
	var testKey toto.Key
	testKey.LoadKey("keys/test", "rsassa-pss-sha256", nil)
	testLink.Sign(testKey)
	testLink.Dump("metadata/test.link")

	// ============================================================
	// STEP 6: PACKAGE STEP - Create distribution archive
	// ============================================================
	fmt.Println("=== Running package step ===")
	
	// Create a tar archive of the compiled binary
	Run(".", "tar", "-cvf", "artifacts/package.tar", "artifacts/hello")

	// Create a signed attestation for the package step
	var pkgLink toto.Metablock
	pkgLink.Signed = toto.Link{
		Type: "link",
		Name: "package",
	}
	var pkgKey toto.Key
	pkgKey.LoadKey("keys/package", "rsassa-pss-sha256", nil)
	pkgLink.Sign(pkgKey)
	pkgLink.Dump("metadata/package.link")

	fmt.Println("\n✅ Supply chain completed!")
	fmt.Println("📁 Generated files:")
	fmt.Println("   - metadata/root.layout (signed supply chain definition)")
	fmt.Println("   - metadata/build.link  (build step attestation)")
	fmt.Println("   - metadata/test.link   (test step attestation)")
	fmt.Println("   - metadata/package.link (package step attestation)")
	fmt.Println("\n🔍 Now run: go run src/verifier.go")
}
