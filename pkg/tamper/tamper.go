// Package tamper provides functionality to simulate supply chain attacks
// for demonstration purposes. It allows modifying artifacts or metadata
// to show how in-toto detects tampering.
//
// WARNING: This is for educational/demonstration purposes only.
// In a real environment, tampering with signed artifacts would be malicious.
package tamper

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TamperResult holds the result of a tampering operation.
type TamperResult struct {
	Success      bool   `json:"success"`      // Whether tampering was performed
	Target       string `json:"target"`       // What was tampered with
	TargetType   string `json:"targetType"`   // "artifact" or "metadata"
	Method       string `json:"method"`       // How it was tampered
	Description  string `json:"description"`  // Human-readable description
	Error        string `json:"error"`        // Error if tampering failed
	OriginalSize int64  `json:"originalSize"` // Size before tampering
	NewSize      int64  `json:"newSize"`      // Size after tampering
}

// Tamperer provides methods to simulate supply chain attacks.
type Tamperer struct {
	artifactsDir string
	metadataDir  string
}

// New creates a new Tamperer with the given directories.
func New(artifactsDir, metadataDir string) *Tamperer {
	return &Tamperer{
		artifactsDir: artifactsDir,
		metadataDir:  metadataDir,
	}
}

// NewDefault creates a Tamperer with default directories.
func NewDefault() *Tamperer {
	return New("artifacts", "metadata")
}

// TamperBinary simulates an attacker modifying the compiled binary.
//
// This is a common supply chain attack where an attacker:
// 1. Gains access to the build artifacts
// 2. Modifies the binary to include malicious code
// 3. Hopes the modification goes undetected
//
// In-toto detects this because the binary was modified AFTER
// the build step created its signed link attestation.
func (t *Tamperer) TamperBinary() TamperResult {
	result := TamperResult{
		Target:     "hello",
		TargetType: "artifact",
		Method:     "append_malicious_bytes",
	}

	binaryPath := filepath.Join(t.artifactsDir, "hello")

	// Check if binary exists
	info, err := os.Stat(binaryPath)
	if err != nil {
		result.Error = fmt.Sprintf("Binary not found: %v", err)
		result.Description = "Cannot tamper - binary does not exist. Run the pipeline first."
		return result
	}
	result.OriginalSize = info.Size()

	// Open the binary for appending
	f, err := os.OpenFile(binaryPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		result.Error = fmt.Sprintf("Failed to open binary: %v", err)
		return result
	}
	defer f.Close()

	// Append "malicious" bytes to the binary
	// In a real attack, this could be shellcode, backdoor, etc.
	maliciousPayload := []byte("\n// MALICIOUS CODE INJECTED BY ATTACKER //\n")
	maliciousPayload = append(maliciousPayload, []byte(fmt.Sprintf("// Timestamp: %s\n", time.Now().Format(time.RFC3339)))...)

	if _, err := f.Write(maliciousPayload); err != nil {
		result.Error = fmt.Sprintf("Failed to write malicious bytes: %v", err)
		return result
	}

	// Get new size
	info, _ = os.Stat(binaryPath)
	result.NewSize = info.Size()

	result.Success = true
	result.Description = fmt.Sprintf("Injected %d bytes of 'malicious' code into the hello binary. The binary size changed from %d to %d bytes. This simulates an attacker modifying the compiled software.",
		result.NewSize-result.OriginalSize, result.OriginalSize, result.NewSize)

	return result
}

// TamperSourceCode simulates an attacker modifying the source code after build.
//
// This attack modifies hello.go after it was already compiled.
// While the binary is unchanged, this shows source/binary mismatch detection.
func (t *Tamperer) TamperSourceCode() TamperResult {
	result := TamperResult{
		Target:     "hello.go",
		TargetType: "artifact",
		Method:     "modify_source",
	}

	sourcePath := filepath.Join(t.artifactsDir, "hello.go")

	info, err := os.Stat(sourcePath)
	if err != nil {
		result.Error = fmt.Sprintf("Source file not found: %v", err)
		result.Description = "Cannot tamper - source does not exist. Run the pipeline first."
		return result
	}
	result.OriginalSize = info.Size()

	// Read current content
	content, err := os.ReadFile(sourcePath)
	if err != nil {
		result.Error = fmt.Sprintf("Failed to read source: %v", err)
		return result
	}

	// Append malicious code
	maliciousCode := `
// BACKDOOR INJECTED BY ATTACKER
func init() {
    // This would exfiltrate data, open a reverse shell, etc.
    // Injected at: ` + time.Now().Format(time.RFC3339) + `
}
`
	newContent := append(content, []byte(maliciousCode)...)

	if err := os.WriteFile(sourcePath, newContent, 0644); err != nil {
		result.Error = fmt.Sprintf("Failed to write modified source: %v", err)
		return result
	}

	info, _ = os.Stat(sourcePath)
	result.NewSize = info.Size()

	result.Success = true
	result.Description = fmt.Sprintf("Injected backdoor code into hello.go source file. Size changed from %d to %d bytes. This simulates source code tampering.",
		result.OriginalSize, result.NewSize)

	return result
}

// TamperPackage simulates an attacker modifying the final package.
//
// This is a critical attack vector - modifying the distributed package
// that end users will download and install.
func (t *Tamperer) TamperPackage() TamperResult {
	result := TamperResult{
		Target:     "package.tar",
		TargetType: "artifact",
		Method:     "corrupt_archive",
	}

	packagePath := filepath.Join(t.artifactsDir, "package.tar")

	info, err := os.Stat(packagePath)
	if err != nil {
		result.Error = fmt.Sprintf("Package not found: %v", err)
		result.Description = "Cannot tamper - package does not exist. Run the pipeline first."
		return result
	}
	result.OriginalSize = info.Size()

	// Append bytes to corrupt the archive
	f, err := os.OpenFile(packagePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		result.Error = fmt.Sprintf("Failed to open package: %v", err)
		return result
	}
	defer f.Close()

	corruptionData := []byte("\n--- PACKAGE TAMPERED BY ATTACKER ---\n")
	if _, err := f.Write(corruptionData); err != nil {
		result.Error = fmt.Sprintf("Failed to corrupt package: %v", err)
		return result
	}

	info, _ = os.Stat(packagePath)
	result.NewSize = info.Size()

	result.Success = true
	result.Description = fmt.Sprintf("Corrupted package.tar archive. Size changed from %d to %d bytes. This simulates an attacker modifying the distribution package.",
		result.OriginalSize, result.NewSize)

	return result
}

// TamperMetadata simulates an attacker trying to forge link metadata.
//
// This is a sophisticated attack where the attacker tries to modify
// the signed content. Without the private key to re-sign, the signature
// will become invalid and verification will fail.
func (t *Tamperer) TamperMetadata(stepName string) TamperResult {
	result := TamperResult{
		Target:     stepName + ".link",
		TargetType: "metadata",
		Method:     "modify_link",
	}

	linkPath := filepath.Join(t.metadataDir, stepName+".link")

	info, err := os.Stat(linkPath)
	if err != nil {
		result.Error = fmt.Sprintf("Link file not found: %v", err)
		result.Description = "Cannot tamper - link does not exist. Run the pipeline first."
		return result
	}
	result.OriginalSize = info.Size()

	// Read the link file
	content, err := os.ReadFile(linkPath)
	if err != nil {
		result.Error = fmt.Sprintf("Failed to read link: %v", err)
		return result
	}

	// Modify the actual JSON content to invalidate the signature
	// We'll modify the "signed" portion which will break the cryptographic signature
	// Replace the step name inside the JSON to simulate tampering with the attestation
	contentStr := string(content)

	// Find and modify the "name" field in the signed portion
	// This changes the signed content, making the signature invalid
	oldName := fmt.Sprintf(`"name":"%s"`, stepName)
	newName := fmt.Sprintf(`"name":"%s_TAMPERED"`, stepName)

	if !strings.Contains(contentStr, oldName) {
		// Try with spaces
		oldName = fmt.Sprintf(`"name": "%s"`, stepName)
		newName = fmt.Sprintf(`"name": "%s_TAMPERED"`, stepName)
	}

	modifiedContent := strings.Replace(contentStr, oldName, newName, 1)

	if modifiedContent == contentStr {
		// Fallback: just corrupt the signature itself
		modifiedContent = strings.Replace(contentStr, `"sig":"`, `"sig":"XX`, 1)
	}

	if err := os.WriteFile(linkPath, []byte(modifiedContent), 0644); err != nil {
		result.Error = fmt.Sprintf("Failed to write modified link: %v", err)
		return result
	}

	info, _ = os.Stat(linkPath)
	result.NewSize = info.Size()

	result.Success = true
	result.Description = fmt.Sprintf("Modified %s.link metadata file by altering the signed content. The cryptographic signature is now invalid. Verification will detect this tampering.",
		stepName)

	return result
}

// GetAvailableTamperOptions returns a list of tampering options based on what exists.
func (t *Tamperer) GetAvailableTamperOptions() []string {
	options := []string{}

	if _, err := os.Stat(filepath.Join(t.artifactsDir, "hello")); err == nil {
		options = append(options, "binary")
	}
	if _, err := os.Stat(filepath.Join(t.artifactsDir, "hello.go")); err == nil {
		options = append(options, "source")
	}
	if _, err := os.Stat(filepath.Join(t.artifactsDir, "package.tar")); err == nil {
		options = append(options, "package")
	}
	if _, err := os.Stat(filepath.Join(t.metadataDir, "build.link")); err == nil {
		options = append(options, "build-link")
	}
	if _, err := os.Stat(filepath.Join(t.metadataDir, "test.link")); err == nil {
		options = append(options, "test-link")
	}
	if _, err := os.Stat(filepath.Join(t.metadataDir, "package.link")); err == nil {
		options = append(options, "package-link")
	}

	return options
}
