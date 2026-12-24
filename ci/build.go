package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// imageName is the Name tag of each CI image.
const imageName = "confined-ci"

type ec2Items struct {
	VolumeID   string   `xml:"volumeSet>item>volumeId"`
	SnapshotID string   `xml:"snapshotId"`
	Statuses   []string `xml:"snapshotSet>item>status"`
	ImageID    string   `xml:"imageId"`
	Instance   string   `xml:"instancesSet>item>instanceId"`
	Images     []struct {
		ImageID    string `xml:"imageId"`
		SnapshotID string `xml:"blockDeviceMapping>item>ebs>snapshotId"`
	} `xml:"imagesSet>item"`
}

// makeImage registers an AMI of the running root with the programs of source, under the name, and returns the
// AMI's ID. The AMI's snapshot is complete before the registration.
func makeImage(caller awsCaller, name, goRoot, source string) (string, error) {
	kernelWork := work + "/kernel"
	if err := os.MkdirAll(kernelWork, 0o755); err != nil {
		return "", err
	}
	kernel, err := buildKernel(source, kernelWork)
	if err != nil {
		return "", err
	}
	// The root filesystem holds the tree alone, because every other filesystem is a mount.
	tree := work + "/tree"
	if err := run("", nil, "cp", "-a", "--one-file-system", "/", tree); err != nil {
		return "", err
	}
	for _, directory := range []string{"dev", "etc", "proc", "run", "sys", "tmp", "usr/local", "var"} {
		if err := os.MkdirAll(filepath.Join(tree, directory), 0o755); err != nil {
			return "", err
		}
	}
	// mke2fs makes its own lost+found.
	if err := os.RemoveAll(tree + "/lost+found"); err != nil {
		return "", err
	}
	if err := installPrograms(goRoot, source, tree); err != nil {
		return "", err
	}
	// The launch attaches a volume of 8 GiB for the disk of the image.
	device, err := blankDisk("/sys", 8)
	if err != nil {
		return "", err
	}
	if err := writeDisk(device, kernel, tree, filepath.Dir(tree)); err != nil {
		return "", err
	}
	instance, err := metadata("instance-id")
	if err != nil {
		return "", err
	}
	var volumes ec2Items
	if err := caller.ec2Query(&volumes, "DescribeVolumes", "Filter.1.Name", "attachment.instance-id", "Filter.1.Value.1", instance,
		"Filter.2.Name", "attachment.device", "Filter.2.Value.1", "/dev/sdg"); err != nil {
		return "", err
	}
	var snapshot ec2Items
	if err := caller.ec2Query(&snapshot, "CreateSnapshot", "VolumeId", volumes.VolumeID,
		"TagSpecification.1.ResourceType", "snapshot", "TagSpecification.1.Tag.1.Key", "Name", "TagSpecification.1.Tag.1.Value", imageName); err != nil {
		return "", err
	}
	if err := waitFor(30*time.Minute, func() error {
		var found ec2Items
		if err := caller.ec2Query(&found, "DescribeSnapshots", "SnapshotId.1", snapshot.SnapshotID); err != nil {
			return err
		}
		if len(found.Statuses) != 1 || found.Statuses[0] != "completed" {
			return fmt.Errorf("the snapshot %s is %v", snapshot.SnapshotID, found.Statuses)
		}
		return nil
	}); err != nil {
		return "", err
	}
	var image ec2Items
	err = caller.ec2Query(&image, "RegisterImage", "Name", name, "Architecture", "arm64", "BootMode", "uefi", "EnaSupport", "true",
		"VirtualizationType", "hvm", "RootDeviceName", "/dev/xvda", "BlockDeviceMapping.1.DeviceName", "/dev/xvda",
		"BlockDeviceMapping.1.Ebs.SnapshotId", snapshot.SnapshotID, "BlockDeviceMapping.1.Ebs.VolumeType", "gp3",
		"TagSpecification.1.ResourceType", "image", "TagSpecification.1.Tag.1.Key", "Name", "TagSpecification.1.Tag.1.Value", imageName)
	return image.ImageID, err
}

// bootTest starts an instance of the image, which records a pass once ci runs under its confined, and ends it.
func bootTest(current runTags, image string) error {
	template, err := tag("BootTemplate")
	if err != nil {
		return err
	}
	parameters := []string{"LaunchTemplate.LaunchTemplateId", template, "ImageId", image, "MinCount", "1", "MaxCount", "1",
		"TagSpecification.1.ResourceType", "instance"}
	for i, pair := range [][2]string{{"Name", imageName}, {"Phase", "boot"}, {"Run", current.runID}, {"Bucket", current.bucket}} {
		prefix := "TagSpecification.1.Tag." + strconv.Itoa(i+1)
		parameters = append(parameters, prefix+".Key", pair[0], prefix+".Value", pair[1])
	}
	var launched ec2Items
	if err := current.caller.ec2Query(&launched, "RunInstances", parameters...); err != nil {
		return err
	}
	failed := waitFor(10*time.Minute, func() error {
		found, err := current.caller.exists(current.bucket, "runs/"+current.runID+"/boot/passed")
		if err == nil && !found {
			err = fmt.Errorf("the instance %s of %s recorded no pass", launched.Instance, image)
		}
		return err
	})
	return errors.Join(failed, current.caller.ec2Query(nil, "TerminateInstances", "InstanceId.1", launched.Instance))
}

// promote makes the image the one that the next run starts, keeps previous as the previous image, and removes
// every other CI image.
func promote(caller awsCaller, image, previous string) error {
	for name, value := range map[string]string{"/confined-ci/previous-image": previous, "/confined-ci/image": image} {
		if err := caller.call("ssm", "AmazonSSM.PutParameter", map[string]any{"Name": name, "Value": value, "Type": "String", "Overwrite": true}, nil); err != nil {
			return err
		}
	}
	var found ec2Items
	if err := caller.ec2Query(&found, "DescribeImages", "Owner.1", "self", "Filter.1.Name", "tag:Name", "Filter.1.Value.1", imageName); err != nil {
		return err
	}
	for _, old := range found.Images {
		if old.ImageID == image || old.ImageID == previous {
			continue
		}
		if err := caller.ec2Query(nil, "DeregisterImage", "ImageId", old.ImageID); err != nil {
			return err
		}
		if err := caller.ec2Query(nil, "DeleteSnapshot", "SnapshotId", old.SnapshotID); err != nil {
			return err
		}
	}
	return nil
}

// build makes the next CI image from the commit, whose source it only compiles, boots it, publishes its tree as
// the builder, and promotes it.
func build(current runTags, commit, source, goRoot string) error {
	image, err := makeImage(current.caller, imageName+"-"+current.runID, goRoot, source)
	if err != nil {
		return err
	}
	if err := bootTest(current, image); err != nil {
		return err
	}
	keyID, err := tag("KeyId")
	if err != nil {
		return err
	}
	releaseBucket, err := tag("ReleaseBucket")
	if err != nil {
		return err
	}
	if err := current.caller.publishBuilder(releaseBucket, keyID, commit, work+"/tree", work, uint64(time.Now().Unix())); err != nil {
		return err
	}
	previous, err := metadata("ami-id")
	if err != nil {
		return err
	}
	return promote(current.caller, image, previous)
}

// bootstrap makes the first CI image from the checkout, as docs/ci.md describes under "The first image".
func bootstrap(source string) error {
	// The container starts with an empty /var.
	if err := makeWorkDirectories(); err != nil {
		return err
	}
	goRoot, err := newestGo()
	if err != nil {
		return err
	}
	var caller awsCaller
	if caller.region, err = metadata("placement/region"); err != nil {
		return err
	}
	image, err := makeImage(caller, imageName+"-bootstrap-"+strconv.FormatInt(time.Now().Unix(), 10), goRoot, source)
	if err != nil {
		return err
	}
	fmt.Println("ci: the bootstrap registered", image)
	return promote(caller, image, image)
}
