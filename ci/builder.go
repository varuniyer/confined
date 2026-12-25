package main

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// pullBuilder writes the files of the recorded builder to tree once cosign verifies the signature on its digest.
func (caller awsCaller) pullBuilder(goRoot, tree, work string) error {
	var recorded struct{ Parameter struct{ Value string } }
	if err := caller.call("ssm", "AmazonSSM.GetParameter", map[string]any{"Name": "/sealed-go-linux-build/builder-digest"}, &recorded); err != nil {
		return err
	}
	var public struct{ PublicKey []byte }
	if err := caller.call("kms", "TrentService.GetPublicKey", map[string]any{"KeyId": "alias/sealed-go-linux-builder"}, &public); err != nil {
		return err
	}
	var authorization struct {
		AuthorizationData []struct{ AuthorizationToken, ProxyEndpoint string }
	}
	if err := caller.call("ecr", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken", map[string]any{}, &authorization); err != nil {
		return err
	}
	if len(authorization.AuthorizationData) != 1 {
		return errors.New("ECR gave no authorization")
	}
	// The token is the base64 of the user AWS, a colon, and the password.
	token, err := base64.StdEncoding.DecodeString(authorization.AuthorizationData[0].AuthorizationToken)
	if err != nil {
		return err
	}
	user, password, found := strings.Cut(string(token), ":")
	if !found {
		return errors.New("ECR's authorization token holds no password")
	}
	registry := strings.TrimPrefix(authorization.AuthorizationData[0].ProxyEndpoint, "https://")

	directory, err := os.MkdirTemp(work, "builder")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	for _, program := range []string{"github.com/sigstore/cosign/v3/cmd/cosign@latest", "github.com/google/go-containerregistry/cmd/crane@latest"} {
		if err := run(directory, append([]string{"GOBIN=" + directory, "CGO_ENABLED=0", "GOTOOLCHAIN=local"}, verifiedModules...),
			goRoot+"/bin/go", "install", program); err != nil {
			return err
		}
	}
	// crane reads the password from standard input and stores the login in DOCKER_CONFIG, where cosign reads it.
	login := exec.Command(directory+"/crane", "auth", "login", registry, "--username", user, "--password-stdin")
	login.Env = append(os.Environ(), "DOCKER_CONFIG="+directory)
	login.Stdin, login.Stdout, login.Stderr = strings.NewReader(password), os.Stdout, os.Stderr
	if err := login.Run(); err != nil {
		return fmt.Errorf("crane cannot sign in to %s: %w", registry, err)
	}
	keyFile, archive := directory+"/builder.pub", directory+"/builder.tar"
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public.PublicKey}), 0o644); err != nil {
		return err
	}
	image := registry + "/sealed-go-linux-builder@" + recorded.Parameter.Value
	environment := []string{"DOCKER_CONFIG=" + directory}
	// The signature has no transparency log entry.
	if err := run(directory, environment, directory+"/cosign", "verify", "--key", keyFile, "--insecure-ignore-tlog=true", image); err != nil {
		return err
	}
	if err := run(directory, environment, directory+"/crane", "export", image, archive); err != nil {
		return err
	}
	return run("", nil, "tar", "-x", "-f", archive, "-C", tree)
}
