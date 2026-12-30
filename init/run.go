package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

// killCgroups ends every process of the services' and helpers' cgroups and removes the cgroups. Its caller is
// in the init cgroup, which it passes over.
func killCgroups() {
	entries, err := os.ReadDir(cgroupRoot)
	if err != nil {
		logLine("failed", err.Error())
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == filepath.Base(initCgroup) {
			continue
		}
		cgroup := serviceCgroup(entry.Name())
		if err := killCgroup(cgroup); err != nil {
			logLine("failed", err.Error())
		}
		removeCgroup(cgroup)
	}
}

// run runs each service of the configuration once, in order, in cgroups below cgroupRoot, and returns the exit
// status.
func run(configurationFile string) int {
	err := func() error {
		if err := load(configurationFile); err != nil {
			return err
		}
		if len(loaded.Steps) > 0 || loaded.DropPrivileges != nil || loaded.PacketFilter != nil {
			return fmt.Errorf("run takes a configuration of services and network_namespaces alone")
		}
		for _, configuredService := range loaded.Services {
			if !configuredService.Wait || configuredService.Restart || configuredService.EverySeconds != nil {
				return fmt.Errorf("%s: run takes services with wait and without restart and every_seconds", configuredService.Name)
			}
		}
		if err := enableControllers(cgroupRoot, []string{"0"}); err != nil {
			return err
		}
		if err := attachDestinationFilter(loaded); err != nil {
			return err
		}
		return makeNetworkNamespaces(loaded.NetworkNamespaces)
	}()
	if err != nil {
		logLine("failed", err.Error())
		return 1
	}
	// A signal that ends the run ends its services too. verify raises SIGTERM in the run's process for a service
	// that it finds wrong.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		<-signals
		killCgroups()
		os.Exit(1)
	}()
	go waitForEveryChild()
	for _, configuredService := range loaded.Services {
		started, ended := make(chan error, 1), make(chan struct{})
		go func() {
			supervise(configuredService, started)
			close(ended)
		}()
		err := <-started
		<-ended
		// A process that the service left running would hold its output open and outlast the run.
		killCgroups()
		logCopiers.Wait()
		if err != nil {
			logLine("failed", configuredService.Name+": "+err.Error())
			return 1
		}
	}
	return 0
}
