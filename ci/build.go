package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// imageName is the Name tag of each CI image.
const imageName = "confined-ci"

type ec2Items struct {
	VolumeID   string   `xml:"volumeSet>item>volumeId"`
	SnapshotID string   `xml:"snapshotId"`
	Statuses   []string `xml:"snapshotSet>item>status"`
	ImageID    string   `xml:"imageId"`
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
