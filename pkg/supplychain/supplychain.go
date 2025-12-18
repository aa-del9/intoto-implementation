// Package supplychain implements the in-toto supply chain execution logic.
// It provides functions to create layouts, execute build/test/package steps,
// and generate cryptographically signed link metadata for each step.
//
// In-toto is a framework for securing the integrity of software supply chains.
// It ensures that each step in the software development process is performed
// by authorized personnel and that no tampering occurs between steps.
package supplychain

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	toto "github.com/in-toto/in-toto-golang/in_toto"
)

// StepResult represents the outcome of executing a supply chain step.
// It captures the step name, execution status, output logs, timing info,
// and the path to the generated link metadata file.
type StepResult struct {
	StepName  string `json:"stepName"`  // Name of the step (build, test, package)
	Success   bool   `json:"success"`   // Whether the step completed successfully
	Output    string `json:"output"`    // Combined stdout/stderr from the step
	Error     string `json:"error"`     // Error message if step failed
	LinkPath  string `json:"linkPath"`  // Path to the generated .link metadata file
	Duration  string `json:"duration"`  // How long the step took to execute
	Timestamp string `json:"timestamp"` // When the step was executed
}

// PipelineResult represents the complete outcome of running the full supply chain.
// It includes results from layout creation and all three steps (build, test, package).
type PipelineResult struct {
	Success      bool         `json:"success"`      // Overall pipeline success status
	LayoutPath   string       `json:"layoutPath"`   // Path to the signed root.layout file
	Steps        []StepResult `json:"steps"`        // Results from each step
	TotalTime    string       `json:"totalTime"`    // Total pipeline execution time
	ErrorMessage string       `json:"errorMessage"` // Error message if pipeline failed
}

// Config holds configuration for the supply chain execution.
// All paths are relative to the project root directory.
type Config struct {
	BaseDir      string // Base directory for the project (default: current directory)
	KeysDir      string // Directory containing RSA key pairs (default: keys/)
	MetadataDir  string // Directory for layout and link files (default: metadata/)
	ArtifactsDir string // Directory for build artifacts (default: artifacts/)
}

// DefaultConfig returns a Config with default path settings.
// Keys are expected in keys/, metadata in metadata/, artifacts in artifacts/.
func DefaultConfig() Config {
	return Config{
		BaseDir:      ".",
		KeysDir:      "keys",
		MetadataDir:  "metadata",
		ArtifactsDir: "artifacts",
	}
}

// SupplyChain manages the execution of an in-toto supply chain.
// It holds configuration and provides methods for each step.
type SupplyChain struct {
	config Config
}

// New creates a new SupplyChain instance with the given configuration.
func New(config Config) *SupplyChain {
	return &SupplyChain{config: config}
}

// NewDefault creates a new SupplyChain with default configuration.
func NewDefault() *SupplyChain {
	return New(DefaultConfig())
}

// keyPath returns the full path to a key file.
// keyName should be like "owner", "build", etc.
// isPublic determines whether to add .pub extension.
func (sc *SupplyChain) keyPath(keyName string, isPublic bool) string {
	if isPublic {
		return filepath.Join(sc.config.KeysDir, keyName+".pub")
	}
	return filepath.Join(sc.config.KeysDir, keyName)
}

// metadataPath returns the full path to a metadata file.
func (sc *SupplyChain) metadataPath(filename string) string {
	return filepath.Join(sc.config.MetadataDir, filename)
}

// artifactPath returns the full path to an artifact file.
func (sc *SupplyChain) artifactPath(filename string) string {
	return filepath.Join(sc.config.ArtifactsDir, filename)
}

// writeFile creates a file with the given content.
// This is used to generate source code files during the build step.
func (sc *SupplyChain) writeFile(filename, content string) error {
	return os.WriteFile(filename, []byte(content), 0644)
}

// runCommand executes a shell command and captures its output.
// Unlike the original implementation that pipes to stdout, this captures
// the output so it can be returned to the web UI.
func (sc *SupplyChain) runCommand(dir, command string, args ...string) (string, error) {
	cmd := exec.Command(command, args...)
	cmd.Dir = dir

	// Capture both stdout and stderr
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()

	// Combine stdout and stderr for the output
	output := stdout.String()
	if stderr.Len() > 0 {
		output += "\n" + stderr.String()
	}

	return output, err
}

// CreateLayout creates and signs the supply chain layout.
//
// The layout is the "root of trust" in in-toto. It defines:
// - Which steps must be performed (build, test, package)
// - Which keys are authorized to sign each step
// - Expiration date for the layout
//
// The layout is signed by the "owner" key, which represents the
// project maintainer or security team.
func (sc *SupplyChain) CreateLayout() (string, error) {
	// Load public keys for each authorized functionary (developer/CI system)
	// These keys determine WHO is allowed to perform each step
	var buildPub, testPub, packagePub toto.Key

	if err := buildPub.LoadKey(sc.keyPath("build", true), "rsassa-pss-sha256", nil); err != nil {
		return "", fmt.Errorf("failed to load build public key: %w", err)
	}
	if err := testPub.LoadKey(sc.keyPath("test", true), "rsassa-pss-sha256", nil); err != nil {
		return "", fmt.Errorf("failed to load test public key: %w", err)
	}
	if err := packagePub.LoadKey(sc.keyPath("package", true), "rsassa-pss-sha256", nil); err != nil {
		return "", fmt.Errorf("failed to load package public key: %w", err)
	}

	// Create the key map - maps key identifiers to actual key objects
	keys := map[string]toto.Key{
		"build":   buildPub,
		"test":    testPub,
		"package": packagePub,
	}

	// Create the layout structure
	// The layout defines the expected supply chain: what steps, in what order,
	// signed by which keys
	layout := toto.Metablock{
		Signed: toto.Layout{
			Type:    "layout",
			Expires: time.Now().Add(24 * time.Hour).Format("2006-01-02T15:04:05Z"),
			Keys:    keys,
			Steps: []toto.Step{
				{
					PubKeys: []string{"build"},
				},
				{
					PubKeys: []string{"test"},
				},
				{
					PubKeys: []string{"package"},
				},
			},
		},
	}

	// Load the owner's private key to sign the layout
	// The owner key is the ultimate authority - it vouches for the entire supply chain
	var ownerKey toto.Key
	if err := ownerKey.LoadKey(sc.keyPath("owner", false), "rsassa-pss-sha256", nil); err != nil {
		return "", fmt.Errorf("failed to load owner key: %w", err)
	}

	// Sign the layout with the owner's private key
	// This cryptographic signature ensures the layout cannot be tampered with
	if err := layout.Sign(ownerKey); err != nil {
		return "", fmt.Errorf("failed to sign layout: %w", err)
	}

	// Save the signed layout to disk
	layoutPath := sc.metadataPath("root.layout")
	if err := layout.Dump(layoutPath); err != nil {
		return "", fmt.Errorf("failed to save layout: %w", err)
	}

	return layoutPath, nil
}

// BuildStep executes the build step of the supply chain.
//
// This step:
// 1. Creates a simple Go source file (hello.go)
// 2. Compiles it using 'go build'
// 3. Creates a cryptographically signed "link" metadata file
//
// The link file attests that this build step was performed by an
// authorized developer (holder of the build private key).
func (sc *SupplyChain) BuildStep() StepResult {
	start := time.Now()
	result := StepResult{
		StepName:  "build",
		Timestamp: start.Format(time.RFC3339),
	}

	// Create the source file to be compiled
	// In a real project, this would be your actual source code
	sourceCode := `package main
import "fmt"
func main(){ fmt.Println("Hello Secure World!") }`

	sourcePath := sc.artifactPath("hello.go")
	if err := sc.writeFile(sourcePath, sourceCode); err != nil {
		result.Error = fmt.Sprintf("failed to create source file: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Compile the source code
	output, err := sc.runCommand(sc.config.ArtifactsDir, "go", "build", "hello.go")
	result.Output = output
	if err != nil {
		result.Error = fmt.Sprintf("build failed: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Create the link metadata
	// A "link" is an attestation that records what was done in this step
	var buildLink toto.Metablock
	buildLink.Signed = toto.Link{
		Type: "link",
		Name: "build",
	}

	// Sign the link with the build key
	// This proves the build was done by someone with access to the build key
	var buildKey toto.Key
	if err := buildKey.LoadKey(sc.keyPath("build", false), "rsassa-pss-sha256", nil); err != nil {
		result.Error = fmt.Sprintf("failed to load build key: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	if err := buildLink.Sign(buildKey); err != nil {
		result.Error = fmt.Sprintf("failed to sign build link: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Save the signed link metadata
	linkPath := sc.metadataPath("build.link")
	if err := buildLink.Dump(linkPath); err != nil {
		result.Error = fmt.Sprintf("failed to save build link: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	result.Success = true
	result.LinkPath = linkPath
	result.Duration = time.Since(start).String()
	result.Output = "Build completed successfully.\n" + output
	return result
}

// TestStep executes the test step of the supply chain.
//
// This step:
// 1. Creates a simple test file (hello_test.go)
// 2. Runs 'go test' to execute the tests
// 3. Creates a cryptographically signed "link" metadata file
//
// The link file attests that testing was performed by an
// authorized tester (holder of the test private key).
func (sc *SupplyChain) TestStep() StepResult {
	start := time.Now()
	result := StepResult{
		StepName:  "test",
		Timestamp: start.Format(time.RFC3339),
	}

	// Create a simple test file
	testCode := `package main
import "testing"
func TestX(t *testing.T) {}`

	testPath := sc.artifactPath("hello_test.go")
	if err := sc.writeFile(testPath, testCode); err != nil {
		result.Error = fmt.Sprintf("failed to create test file: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Run the tests
	output, err := sc.runCommand(sc.config.ArtifactsDir, "go", "test", "./")
	result.Output = output
	if err != nil {
		result.Error = fmt.Sprintf("tests failed: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Create the link metadata for the test step
	var testLink toto.Metablock
	testLink.Signed = toto.Link{
		Type: "link",
		Name: "test",
	}

	// Sign with the test key
	var testKey toto.Key
	if err := testKey.LoadKey(sc.keyPath("test", false), "rsassa-pss-sha256", nil); err != nil {
		result.Error = fmt.Sprintf("failed to load test key: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	if err := testLink.Sign(testKey); err != nil {
		result.Error = fmt.Sprintf("failed to sign test link: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Save the signed link metadata
	linkPath := sc.metadataPath("test.link")
	if err := testLink.Dump(linkPath); err != nil {
		result.Error = fmt.Sprintf("failed to save test link: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	result.Success = true
	result.LinkPath = linkPath
	result.Duration = time.Since(start).String()
	result.Output = "Tests passed successfully.\n" + output
	return result
}

// PackageStep executes the package step of the supply chain.
//
// This step:
// 1. Creates a tar archive of the compiled binary
// 2. Creates a cryptographically signed "link" metadata file
//
// The link file attests that packaging was performed by an
// authorized packager (holder of the package private key).
func (sc *SupplyChain) PackageStep() StepResult {
	start := time.Now()
	result := StepResult{
		StepName:  "package",
		Timestamp: start.Format(time.RFC3339),
	}

	// Create a tar archive of the hello binary
	// On Windows, the binary has .exe extension
	binaryPath := sc.artifactPath("hello")

	// Check if hello.exe exists (Windows) or hello (Linux/macOS)
	if _, err := os.Stat(binaryPath + ".exe"); err == nil {
		binaryPath = binaryPath + ".exe"
	} else if _, err := os.Stat(binaryPath); err != nil {
		// Neither exists, try to find any hello binary
		result.Error = "compiled binary not found (hello or hello.exe)"
		result.Duration = time.Since(start).String()
		return result
	}

	// Use filepath for proper path handling - run tar from artifacts directory
	output, err := sc.runCommand(sc.config.ArtifactsDir, "tar", "-cvf", "package.tar", filepath.Base(binaryPath))
	result.Output = output
	if err != nil {
		result.Error = fmt.Sprintf("packaging failed: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Create the link metadata for the package step
	var pkgLink toto.Metablock
	pkgLink.Signed = toto.Link{
		Type: "link",
		Name: "package",
	}

	// Sign with the package key
	var pkgKey toto.Key
	if err := pkgKey.LoadKey(sc.keyPath("package", false), "rsassa-pss-sha256", nil); err != nil {
		result.Error = fmt.Sprintf("failed to load package key: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	if err := pkgLink.Sign(pkgKey); err != nil {
		result.Error = fmt.Sprintf("failed to sign package link: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	// Save the signed link metadata
	linkPath := sc.metadataPath("package.link")
	if err := pkgLink.Dump(linkPath); err != nil {
		result.Error = fmt.Sprintf("failed to save package link: %v", err)
		result.Duration = time.Since(start).String()
		return result
	}

	result.Success = true
	result.LinkPath = linkPath
	result.Duration = time.Since(start).String()
	result.Output = "Package created successfully.\n" + output
	return result
}

// RunFullPipeline executes the complete supply chain: layout creation,
// build, test, and package steps.
//
// This demonstrates the full in-toto workflow:
// 1. Layout defines the expected supply chain structure
// 2. Each step produces a signed attestation (link)
// 3. All attestations can later be verified against the layout
func (sc *SupplyChain) RunFullPipeline() PipelineResult {
	start := time.Now()
	result := PipelineResult{
		Steps: make([]StepResult, 0, 3),
	}

	// Step 0: Create the layout (defines the supply chain structure)
	layoutPath, err := sc.CreateLayout()
	if err != nil {
		result.ErrorMessage = fmt.Sprintf("failed to create layout: %v", err)
		result.TotalTime = time.Since(start).String()
		return result
	}
	result.LayoutPath = layoutPath

	// Step 1: Build
	buildResult := sc.BuildStep()
	result.Steps = append(result.Steps, buildResult)
	if !buildResult.Success {
		result.ErrorMessage = "Build step failed"
		result.TotalTime = time.Since(start).String()
		return result
	}

	// Step 2: Test
	testResult := sc.TestStep()
	result.Steps = append(result.Steps, testResult)
	if !testResult.Success {
		result.ErrorMessage = "Test step failed"
		result.TotalTime = time.Since(start).String()
		return result
	}

	// Step 3: Package
	packageResult := sc.PackageStep()
	result.Steps = append(result.Steps, packageResult)
	if !packageResult.Success {
		result.ErrorMessage = "Package step failed"
		result.TotalTime = time.Since(start).String()
		return result
	}

	result.Success = true
	result.TotalTime = time.Since(start).String()
	return result
}
