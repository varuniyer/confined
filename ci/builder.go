package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
)

// builderName is the name under which signed-go-build publishes the builder of sealed-Go-Linux.
const builderName = "source-builder"

// pullBuilder writes the files of the latest builder to tree. The builder key's signature covers a statement of
// signed-go-build, and the statement holds the SHA-256 of the builder's EROFS image.
func (caller awsCaller) pullBuilder(tree, work string) error {
	answer, err := metadata("identity-credentials/ec2/info")
	if err != nil {
		return err
	}
	var identity struct{ AccountId string }
	if err := json.Unmarshal([]byte(answer), &identity); err != nil {
		return err
	}
	object := func(key string) (*http.Request, error) {
		return caller.object(http.MethodGet, "sealed-go-linux-builder-"+identity.AccountId, builderName+"/"+key, nil, 0, hashed(nil))
	}

	request, err := object("latest")
	if err != nil {
		return err
	}
	body, err := content(request)
	if err != nil {
		return err
	}
	var latest struct{ Statement, Signature []byte }
	if err := json.Unmarshal(body, &latest); err != nil {
		return err
	}
	var builderKey struct{ PublicKey []byte }
	if err := caller.call("kms", "TrentService.GetPublicKey", map[string]any{"KeyId": "alias/sealed-go-linux-builder"}, &builderKey); err != nil {
		return err
	}
	parsed, err := x509.ParsePKIXPublicKey(builderKey.PublicKey)
	if err != nil {
		return err
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("the builder key is no ECDSA key")
	}
	statementSum := sha256.Sum256(latest.Statement)
	if !ecdsa.VerifyASN1(public, statementSum[:], latest.Signature) {
		return errors.New("the signature of the builder's statement failed verification")
	}
	var statement struct{ Name, SHA256 string }
	if err := json.Unmarshal(latest.Statement, &statement); err != nil {
		return err
	}
	// The key also signs statements of other names, and the digest goes into the image's address.
	if statement.Name != builderName || !regexp.MustCompile(`\A[0-9a-f]{64}\z`).MatchString(statement.SHA256) {
		return fmt.Errorf("the builder's statement names %q with the digest %q", statement.Name, statement.SHA256)
	}

	// The image streams to the scratch volume, because it can exceed the instance's memory.
	if request, err = object(statement.SHA256); err != nil {
		return err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", request.URL, response.Status)
	}
	image, err := os.CreateTemp(work, "builder-*.erofs")
	if err != nil {
		return err
	}
	defer os.Remove(image.Name())
	defer image.Close()
	sum := sha256.New()
	if _, err := io.Copy(io.MultiWriter(image, sum), response.Body); err != nil {
		return err
	}
	if hex.EncodeToString(sum.Sum(nil)) != statement.SHA256 {
		return errors.New("the builder's image differs from its signed digest")
	}
	return run("", nil, "fsck.erofs", "--extract="+tree, "--overwrite", "--preserve", image.Name())
}
