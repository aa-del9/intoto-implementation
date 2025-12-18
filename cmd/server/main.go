// Package main implements the web server for the In-Toto Supply Chain Security Dashboard.
//
// This server provides a REST API and web UI for:
// - Executing the supply chain pipeline (build, test, package)
// - Verifying supply chain integrity
// - Demonstrating tamper detection
//
// The dashboard visualizes the in-toto concepts and helps understand
// how cryptographic attestations protect software supply chains.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"embed"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/aa-del9/intoto-implementation/pkg/supplychain"
	"github.com/aa-del9/intoto-implementation/pkg/tamper"
	"github.com/aa-del9/intoto-implementation/pkg/verifier"
)

//go:embed static/*
var staticFiles embed.FS

// APIResponse is the standard response format for all API endpoints.
type APIResponse struct {
	Success   bool        `json:"success"`
	Message   string      `json:"message"`
	Data      interface{} `json:"data,omitempty"`
	Timestamp string      `json:"timestamp"`
}

// StatusInfo holds information about the current state of the supply chain.
type StatusInfo struct {
	KeysExist        bool     `json:"keysExist"`
	LayoutExists     bool     `json:"layoutExists"`
	LinksExist       []string `json:"linksExist"`
	ArtifactsExist   []string `json:"artifactsExist"`
	TamperOptions    []string `json:"tamperOptions"`
	LastPipelineRun  string   `json:"lastPipelineRun"`
	LastVerification string   `json:"lastVerification"`
}

var (
	// Track last run times for status display
	lastPipelineRun  string
	lastVerification string
)

// sendJSON writes a JSON response to the client.
func sendJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// handleCORS handles CORS preflight requests.
func handleCORS(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusOK)
		return true
	}
	return false
}

// handleStatus returns the current state of the supply chain.
// GET /api/status
func handleStatus(w http.ResponseWriter, r *http.Request) {
	if handleCORS(w, r) {
		return
	}

	status := StatusInfo{
		LinksExist:       []string{},
		ArtifactsExist:   []string{},
		LastPipelineRun:  lastPipelineRun,
		LastVerification: lastVerification,
	}

	// Check if keys exist
	if _, err := os.Stat("keys/owner.pub"); err == nil {
		status.KeysExist = true
	}

	// Check if layout exists
	if _, err := os.Stat("metadata/root.layout"); err == nil {
		status.LayoutExists = true
	}

	// Check which links exist
	links := []string{"build", "test", "package"}
	for _, link := range links {
		if _, err := os.Stat(filepath.Join("metadata", link+".link")); err == nil {
			status.LinksExist = append(status.LinksExist, link)
		}
	}

	// Check which artifacts exist
	artifacts := []string{"hello.go", "hello", "hello_test.go", "package.tar"}
	for _, artifact := range artifacts {
		if _, err := os.Stat(filepath.Join("artifacts", artifact)); err == nil {
			status.ArtifactsExist = append(status.ArtifactsExist, artifact)
		}
	}

	// Get tamper options
	tamperer := tamper.NewDefault()
	status.TamperOptions = tamperer.GetAvailableTamperOptions()

	sendJSON(w, http.StatusOK, APIResponse{
		Success:   true,
		Message:   "Status retrieved",
		Data:      status,
		Timestamp: time.Now().Format(time.RFC3339),
	})
}

// handleRunPipeline executes the full supply chain pipeline.
// POST /api/pipeline/run
func handleRunPipeline(w http.ResponseWriter, r *http.Request) {
	if handleCORS(w, r) {
		return
	}

	if r.Method != "POST" {
		sendJSON(w, http.StatusMethodNotAllowed, APIResponse{
			Success: false,
			Message: "Method not allowed",
		})
		return
	}

	// Check if keys exist first
	if _, err := os.Stat("keys/owner"); err != nil {
		sendJSON(w, http.StatusBadRequest, APIResponse{
			Success:   false,
			Message:   "Keys not found. Please generate keys first using ./generate-keys.sh",
			Timestamp: time.Now().Format(time.RFC3339),
		})
		return
	}

	// Create supply chain instance and run pipeline
	sc := supplychain.NewDefault()
	result := sc.RunFullPipeline()

	lastPipelineRun = time.Now().Format(time.RFC3339)

	if result.Success {
		sendJSON(w, http.StatusOK, APIResponse{
			Success:   true,
			Message:   "Supply chain pipeline completed successfully",
			Data:      result,
			Timestamp: time.Now().Format(time.RFC3339),
		})
	} else {
		sendJSON(w, http.StatusInternalServerError, APIResponse{
			Success:   false,
			Message:   result.ErrorMessage,
			Data:      result,
			Timestamp: time.Now().Format(time.RFC3339),
		})
	}
}

// handleVerify runs supply chain verification.
// POST /api/verify
func handleVerify(w http.ResponseWriter, r *http.Request) {
	if handleCORS(w, r) {
		return
	}

	if r.Method != "POST" {
		sendJSON(w, http.StatusMethodNotAllowed, APIResponse{
			Success: false,
			Message: "Method not allowed",
		})
		return
	}

	// Check if layout exists
	if _, err := os.Stat("metadata/root.layout"); err != nil {
		sendJSON(w, http.StatusBadRequest, APIResponse{
			Success:   false,
			Message:   "No layout found. Run the pipeline first.",
			Timestamp: time.Now().Format(time.RFC3339),
		})
		return
	}

	// Run verification
	v := verifier.NewDefault()
	result := v.Verify()

	lastVerification = time.Now().Format(time.RFC3339)

	sendJSON(w, http.StatusOK, APIResponse{
		Success:   result.Success,
		Message:   result.Message,
		Data:      result,
		Timestamp: time.Now().Format(time.RFC3339),
	})
}

// handleTamper simulates a supply chain attack.
// POST /api/tamper
func handleTamper(w http.ResponseWriter, r *http.Request) {
	if handleCORS(w, r) {
		return
	}

	if r.Method != "POST" {
		sendJSON(w, http.StatusMethodNotAllowed, APIResponse{
			Success: false,
			Message: "Method not allowed",
		})
		return
	}

	// Parse request body
	var req struct {
		Target string `json:"target"` // binary, source, package, build-link, test-link, package-link
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		sendJSON(w, http.StatusBadRequest, APIResponse{
			Success: false,
			Message: "Invalid request body",
		})
		return
	}

	tamperer := tamper.NewDefault()
	var result tamper.TamperResult

	switch req.Target {
	case "binary":
		result = tamperer.TamperBinary()
	case "source":
		result = tamperer.TamperSourceCode()
	case "package":
		result = tamperer.TamperPackage()
	case "build-link":
		result = tamperer.TamperMetadata("build")
	case "test-link":
		result = tamperer.TamperMetadata("test")
	case "package-link":
		result = tamperer.TamperMetadata("package")
	default:
		sendJSON(w, http.StatusBadRequest, APIResponse{
			Success: false,
			Message: fmt.Sprintf("Unknown tamper target: %s", req.Target),
		})
		return
	}

	if result.Success {
		sendJSON(w, http.StatusOK, APIResponse{
			Success:   true,
			Message:   "Tampering simulated successfully",
			Data:      result,
			Timestamp: time.Now().Format(time.RFC3339),
		})
	} else {
		sendJSON(w, http.StatusInternalServerError, APIResponse{
			Success:   false,
			Message:   result.Error,
			Data:      result,
			Timestamp: time.Now().Format(time.RFC3339),
		})
	}
}

// handleClean removes all artifacts and metadata to reset the demo.
// POST /api/clean
func handleClean(w http.ResponseWriter, r *http.Request) {
	if handleCORS(w, r) {
		return
	}

	if r.Method != "POST" {
		sendJSON(w, http.StatusMethodNotAllowed, APIResponse{
			Success: false,
			Message: "Method not allowed",
		})
		return
	}

	// Clean artifacts
	artifactFiles := []string{"hello.go", "hello", "hello.exe", "hello_test.go", "package.tar"}
	for _, f := range artifactFiles {
		os.Remove(filepath.Join("artifacts", f))
	}

	// Clean metadata
	metadataFiles := []string{"root.layout", "build.link", "test.link", "package.link"}
	for _, f := range metadataFiles {
		os.Remove(filepath.Join("metadata", f))
	}

	lastPipelineRun = ""
	lastVerification = ""

	sendJSON(w, http.StatusOK, APIResponse{
		Success:   true,
		Message:   "All artifacts and metadata cleaned",
		Timestamp: time.Now().Format(time.RFC3339),
	})
}

// handleGenerateKeys generates RSA key pairs for the demo using Go's crypto library.
// POST /api/keys/generate
func handleGenerateKeys(w http.ResponseWriter, r *http.Request) {
	if handleCORS(w, r) {
		return
	}

	if r.Method != "POST" {
		sendJSON(w, http.StatusMethodNotAllowed, APIResponse{
			Success: false,
			Message: "Method not allowed",
		})
		return
	}

	// Create keys directory if it doesn't exist
	os.MkdirAll("keys", 0755)

	// Key types to generate
	keyTypes := []string{"owner", "build", "test", "package"}
	generated := []string{}

	for _, keyType := range keyTypes {
		privateKeyPath := filepath.Join("keys", keyType)
		publicKeyPath := filepath.Join("keys", keyType+".pub")

		// Skip if keys already exist
		if _, err := os.Stat(privateKeyPath); err == nil {
			generated = append(generated, keyType+" (exists)")
			continue
		}

		// Generate RSA key pair using Go's crypto library (no OpenSSL needed!)
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			sendJSON(w, http.StatusInternalServerError, APIResponse{
				Success:   false,
				Message:   fmt.Sprintf("Failed to generate %s key: %v", keyType, err),
				Timestamp: time.Now().Format(time.RFC3339),
			})
			return
		}

		// Encode private key to PEM format
		privateKeyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
		})

		// Write private key to file
		if err := os.WriteFile(privateKeyPath, privateKeyPEM, 0600); err != nil {
			sendJSON(w, http.StatusInternalServerError, APIResponse{
				Success:   false,
				Message:   fmt.Sprintf("Failed to write %s private key: %v", keyType, err),
				Timestamp: time.Now().Format(time.RFC3339),
			})
			return
		}

		// Encode public key to PEM format
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
		if err != nil {
			sendJSON(w, http.StatusInternalServerError, APIResponse{
				Success:   false,
				Message:   fmt.Sprintf("Failed to marshal %s public key: %v", keyType, err),
				Timestamp: time.Now().Format(time.RFC3339),
			})
			return
		}
		publicKeyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: publicKeyBytes,
		})

		// Write public key to file
		if err := os.WriteFile(publicKeyPath, publicKeyPEM, 0600); err != nil {
			sendJSON(w, http.StatusInternalServerError, APIResponse{
				Success:   false,
				Message:   fmt.Sprintf("Failed to write %s public key: %v", keyType, err),
				Timestamp: time.Now().Format(time.RFC3339),
			})
			return
		}

		generated = append(generated, keyType)
	}

	sendJSON(w, http.StatusOK, APIResponse{
		Success:   true,
		Message:   fmt.Sprintf("Keys generated: %v", generated),
		Data:      map[string]interface{}{"keys": generated},
		Timestamp: time.Now().Format(time.RFC3339),
	})
}

// runCommand executes a shell command.
func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func main() {
	// Set up routes
	mux := http.NewServeMux()

	// API endpoints
	mux.HandleFunc("/api/status", handleStatus)
	mux.HandleFunc("/api/pipeline/run", handleRunPipeline)
	mux.HandleFunc("/api/verify", handleVerify)
	mux.HandleFunc("/api/tamper", handleTamper)
	mux.HandleFunc("/api/clean", handleClean)
	mux.HandleFunc("/api/keys/generate", handleGenerateKeys)

	// Serve static files from embedded filesystem
	staticFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		log.Fatal("Failed to create static filesystem:", err)
	}
	mux.Handle("/", http.FileServer(http.FS(staticFS)))

	// Start server
	port := "8080"
	if p := os.Getenv("PORT"); p != "" {
		port = p
	}

	fmt.Println("╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║     In-Toto Supply Chain Security Dashboard                  ║")
	fmt.Println("╠══════════════════════════════════════════════════════════════╣")
	fmt.Printf("║  Server running at: http://localhost:%s                    ║\n", port)
	fmt.Println("║                                                              ║")
	fmt.Println("║  Open the URL in your browser to access the dashboard.       ║")
	fmt.Println("║  Press Ctrl+C to stop the server.                            ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	log.Fatal(http.ListenAndServe(":"+port, mux))
}
