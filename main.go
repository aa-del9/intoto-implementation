package main

import (
	"fmt"
	"os"
	"os/exec"
	"time"
	toto "github.com/in-toto/in-toto-golang/in_toto"
)

// Write creates a file with the given content
func Write(filename, content string) error {
	return os.WriteFile(filename, []byte(content), 0644)
}

// Run executes a command in the specified directory
func Run(dir, command string, args ...string) error {
	cmd := exec.Command(command, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func main() {
	fmt.Println("=== Creating layout ===")

	// load public keys (allowed developers)
	var buildPub, testPub, packagePub toto.Key
	buildPub.LoadKey("keys/build.pub", "rsassa-pss-sha256", nil)
	testPub.LoadKey("keys/test.pub", "rsassa-pss-sha256", nil)
	packagePub.LoadKey("keys/package.pub", "rsassa-pss-sha256", nil)

	keys := map[string]toto.Key{
		"build": buildPub,
		"test": testPub,
		"package": packagePub,
	}

	layout := toto.Metablock{
		Signed: toto.Layout{
			Type: "layout",
			Expires: time.Now().Add(24*time.Hour).Format("2006-01-02T15:04:05Z"),
			Keys: keys,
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

	// Sign layout
	var ownerKey toto.Key
	ownerKey.LoadKey("keys/owner", "rsassa-pss-sha256", nil)
	layout.Sign(ownerKey)
	layout.Dump("metadata/root.layout")

	fmt.Println("=== Running build step ===")
	Write("artifacts/hello.go", `package main
import "fmt"
func main(){ fmt.Println("Hello Secure World!") }`)
	Run("artifacts", "go", "build", "hello.go")

	var buildLink toto.Metablock
	buildLink.Signed = toto.Link{
		Type: "link",
		Name: "build",
	}
	var buildKey toto.Key
	buildKey.LoadKey("keys/build", "rsassa-pss-sha256", nil)
	buildLink.Sign(buildKey)
	buildLink.Dump("metadata/build.link")

	fmt.Println("=== Running test step ===")
	Write("artifacts/hello_test.go", `package main
import "testing"
func TestX(t *testing.T) {}`)

	Run("artifacts", "go", "test", "./")
	var testLink toto.Metablock
	testLink.Signed = toto.Link{
		Type: "link",
		Name: "test",
	}
	var testKey toto.Key
	testKey.LoadKey("keys/test", "rsassa-pss-sha256", nil)
	testLink.Sign(testKey)
	testLink.Dump("metadata/test.link")

	fmt.Println("=== Running package step ===")
	Run(".", "tar", "-cvf", "artifacts/package.tar", "artifacts/hello")

	var pkgLink toto.Metablock
	pkgLink.Signed = toto.Link{
		Type: "link",
		Name: "package",
	}
	var pkgKey toto.Key
	pkgKey.LoadKey("keys/package", "rsassa-pss-sha256", nil)
	pkgLink.Sign(pkgKey)
	pkgLink.Dump("metadata/package.link")

	fmt.Println("Done! Now run: go run src/verifier.go")
}
