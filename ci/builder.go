package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"

	"signed-go-build/signedbuild"
)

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
	client, err := caller.client()
	if err != nil {
		return err
	}
	builds := signedbuild.Store{Client: client, Bucket: "sealed-go-linux-builder-" + identity.AccountId, KeyAlias: "alias/sealed-go-linux-builder"}
	// sealed-Go-Linux publishes its builder under this name.
	statement, err := builds.Latest("source-builder")
	if err != nil {
		return err
	}
	// The digest goes into the image's address.
	if !regexp.MustCompile(`\A[0-9a-f]{64}\z`).MatchString(statement.SHA256) {
		return fmt.Errorf("the builder's statement holds the digest %q", statement.SHA256)
	}
	// The image streams to the scratch volume, because it can exceed the instance's memory.
	image := work + "/builder.erofs"
	if err := builds.Download(statement, image); err != nil {
		return err
	}
	defer os.Remove(image)
	return run("", nil, "fsck.erofs", "--extract="+tree, "--overwrite", "--preserve", image)
}
