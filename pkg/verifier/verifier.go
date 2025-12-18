// Package verifier implements the in-toto supply chain verification logic.
// It provides functions to verify the cryptographic integrity of the entire
// supply chain by checking layout and link signatures, and validating that
// all expected artifacts exist.
//
// Verification is the final step in the in-toto workflow. It ensures:
// 1. The layout was signed by the project owner (root of trust)
// 2. Each step's link was signed by an authorized functionary
// 3. All expected artifacts were produced
package verifier

import (
	"fmt"
	"os"
	"path/filepath"

	toto "github.com/in-toto/in-toto-golang/in_toto"
)

// LinkVerification holds the result of verifying a single link (step attestation).
type LinkVerification struct {
	StepName       string `json:"stepName"`        // Name of the step (build, test, package)
	SignatureValid bool   `json:"signatureValid"`  // Whether the cryptographic signature is valid
	LinkFound      bool   `json:"linkFound"`       // Whether the link file exists
	Error          string `json:"error,omitempty"` // Error message if verification failed
}

// ArtifactCheck holds the result of checking if an artifact exists.
type ArtifactCheck struct {
	Name   string `json:"name"`   // Artifact filename
	Path   string `json:"path"`   // Full path to artifact
	Exists bool   `json:"exists"` // Whether the artifact exists
	Size   int64  `json:"size"`   // File size in bytes (0 if not exists)
}

// VerificationResult holds the complete result of supply chain verification.
// It includes layout verification, all link verifications, artifact checks,
// and the overall status.
type VerificationResult struct {
	Success          bool               `json:"success"`          // Overall verification result
	LayoutVerified   bool               `json:"layoutVerified"`   // Whether layout signature is valid
	LayoutError      string             `json:"layoutError"`      // Error if layout verification failed
	LinksVerified    []LinkVerification `json:"linksVerified"`    // Results for each link
	ArtifactsChecked []ArtifactCheck    `json:"artifactsChecked"` // Results for each artifact
	OverallStatus    string             `json:"overallStatus"`    // "PASSED" or "FAILED"
	Message          string             `json:"message"`          // Human-readable summary
	TamperDetected   bool               `json:"tamperDetected"`   // Whether tampering was detected
	TamperDetails    string             `json:"tamperDetails"`    // Details about detected tampering
}

// Config holds configuration for the verifier.
type Config struct {
	KeysDir      string // Directory containing public keys
	MetadataDir  string // Directory containing layout and link files
	ArtifactsDir string // Directory containing build artifacts
}

// DefaultConfig returns a Config with default path settings.
func DefaultConfig() Config {
	return Config{
		KeysDir:      "keys",
		MetadataDir:  "metadata",
		ArtifactsDir: "artifacts",
	}
}

// Verifier performs in-toto supply chain verification.
type Verifier struct {
	config Config
}

// New creates a new Verifier with the given configuration.
func New(config Config) *Verifier {
	return &Verifier{config: config}
}

// NewDefault creates a new Verifier with default configuration.
func NewDefault() *Verifier {
	return New(DefaultConfig())
}

// keyPath returns the full path to a public key file.
func (v *Verifier) keyPath(keyName string) string {
	return filepath.Join(v.config.KeysDir, keyName+".pub")
}

// metadataPath returns the full path to a metadata file.
func (v *Verifier) metadataPath(filename string) string {
	return filepath.Join(v.config.MetadataDir, filename)
}

// artifactPath returns the full path to an artifact file.
func (v *Verifier) artifactPath(filename string) string {
	return filepath.Join(v.config.ArtifactsDir, filename)
}

// VerifyLayout verifies the layout signature using the owner's public key.
//
// The layout is the root of trust in in-toto. If the layout signature is
// invalid, the entire supply chain cannot be trusted. This could indicate:
// - The layout was tampered with
// - The wrong owner key is being used
// - The layout file is corrupted
func (v *Verifier) VerifyLayout() (bool, string) {
	// Load the layout from disk
	var layout toto.Metablock
	layoutPath := v.metadataPath("root.layout")
	if err := layout.Load(layoutPath); err != nil {
		return false, fmt.Sprintf("Failed to load layout from %s: %v", layoutPath, err)
	}

	// Load the owner's public key
	// This is the key that should have signed the layout
	var ownerKey toto.Key
	ownerPubPath := v.keyPath("owner")
	if err := ownerKey.LoadKey(ownerPubPath, "rsassa-pss-sha256", nil); err != nil {
		return false, fmt.Sprintf("Failed to load owner public key from %s: %v", ownerPubPath, err)
	}

	// Verify the cryptographic signature
	// This uses RSA-PSS with SHA-256 to verify the signature
	if err := layout.VerifySignature(ownerKey); err != nil {
		return false, fmt.Sprintf("Layout signature verification failed: %v", err)
	}

	return true, "Layout signature verified successfully"
}

// VerifyLink verifies a single step's link signature.
//
// Each step in the supply chain produces a "link" - a signed attestation
// that the step was performed. This function verifies that:
// 1. The link file exists
// 2. The link was signed by the expected key for that step
//
// If verification fails, it could indicate:
// - The link was tampered with after signing
// - The wrong key is being used
// - An unauthorized person performed the step
func (v *Verifier) VerifyLink(stepName string) LinkVerification {
	result := LinkVerification{
		StepName: stepName,
	}

	// Load the link metadata
	linkPath := v.metadataPath(stepName + ".link")
	var link toto.Metablock
	if err := link.Load(linkPath); err != nil {
		result.Error = fmt.Sprintf("Failed to load link: %v", err)
		return result
	}
	result.LinkFound = true

	// Load the public key for this step
	var stepKey toto.Key
	if err := stepKey.LoadKey(v.keyPath(stepName), "rsassa-pss-sha256", nil); err != nil {
		result.Error = fmt.Sprintf("Failed to load %s public key: %v", stepName, err)
		return result
	}

	// Verify the signature
	if err := link.VerifySignature(stepKey); err != nil {
		result.Error = fmt.Sprintf("Signature verification failed: %v", err)
		return result
	}

	result.SignatureValid = true
	return result
}

// CheckArtifact checks if an artifact file exists and returns its info.
func (v *Verifier) CheckArtifact(filename string) ArtifactCheck {
	path := v.artifactPath(filename)
	result := ArtifactCheck{
		Name: filename,
		Path: path,
	}

	info, err := os.Stat(path)
	if err == nil {
		result.Exists = true
		result.Size = info.Size()
	}

	return result
}

// Verify performs complete supply chain verification.
//
// This is the main verification function that checks:
// 1. Layout signature (root of trust)
// 2. All link signatures (step attestations)
// 3. Artifact existence
//
// The verification passes only if ALL checks pass. Any failure
// indicates potential tampering or misconfiguration.
func (v *Verifier) Verify() VerificationResult {
	result := VerificationResult{
		LinksVerified:    make([]LinkVerification, 0, 3),
		ArtifactsChecked: make([]ArtifactCheck, 0, 2),
	}

	// Step 1: Verify the layout signature
	// This is the most critical check - the layout is our root of trust
	layoutOK, layoutMsg := v.VerifyLayout()
	result.LayoutVerified = layoutOK
	if !layoutOK {
		result.LayoutError = layoutMsg
		result.OverallStatus = "FAILED"
		result.Message = "Layout verification failed - supply chain cannot be trusted"
		result.TamperDetected = true
		result.TamperDetails = "Layout signature is invalid. The supply chain definition may have been tampered with."
		return result
	}

	// Step 2: Verify all link signatures
	// Each link proves that an authorized functionary performed that step
	steps := []string{"build", "test", "package"}
	allLinksValid := true

	for _, step := range steps {
		linkResult := v.VerifyLink(step)
		result.LinksVerified = append(result.LinksVerified, linkResult)

		if !linkResult.SignatureValid {
			allLinksValid = false
			result.TamperDetected = true
			result.TamperDetails = fmt.Sprintf("Link signature for '%s' step is invalid. This step may have been tampered with or performed by an unauthorized party.", step)
		}
	}

	// Step 3: Check that expected artifacts exist
	// This verifies the supply chain actually produced the expected outputs
	// Note: On Windows, the binary is hello.exe; on Linux/macOS it's hello
	allArtifactsExist := true

	// Check for hello binary (try both hello and hello.exe)
	helloCheck := v.CheckArtifact("hello")
	if !helloCheck.Exists {
		// Try hello.exe for Windows
		helloCheck = v.CheckArtifact("hello.exe")
		if helloCheck.Exists {
			helloCheck.Name = "hello (hello.exe)" // Update name for clarity
		}
	}
	result.ArtifactsChecked = append(result.ArtifactsChecked, helloCheck)
	if !helloCheck.Exists {
		allArtifactsExist = false
	}

	// Check for package.tar
	tarCheck := v.CheckArtifact("package.tar")
	result.ArtifactsChecked = append(result.ArtifactsChecked, tarCheck)
	if !tarCheck.Exists {
		allArtifactsExist = false
	}

	// Determine overall status
	if allLinksValid && allArtifactsExist {
		result.Success = true
		result.OverallStatus = "PASSED"
		result.Message = "All signatures verified successfully. Supply chain integrity maintained. The software package can be trusted."
	} else if !allLinksValid {
		result.OverallStatus = "FAILED"
		result.Message = "One or more link signatures are invalid. Supply chain integrity compromised!"
	} else {
		result.OverallStatus = "WARNING"
		result.Message = "Signatures valid but some artifacts are missing."
	}

	return result
}
