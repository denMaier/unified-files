package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type serviceRequest struct {
	Action   string       `json:"action"`
	Services serviceState `json:"services"`
}

func serviceCommand(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("systemctl failed: %w: %s", err, output)
	}
	return output, nil
}

// Fixed unit names only; this privileged helper never accesses the data mount.
func runServiceHelper() error {
	if os.Geteuid() != 0 {
		return errors.New("service-control requires root")
	}
	var request serviceRequest
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("expected one service request")
	}
	units := []string{"unified-samba.service", "unified-sftpgo.service"}
	switch request.Action {
	case "status":
		active := []bool{}
		for _, unit := range units {
			output, err := serviceCommand("show", "--property=ActiveState", "--value", unit)
			if err != nil {
				return err
			}
			switch string(bytes.TrimSpace(output)) {
			case "active":
				active = append(active, true)
			case "inactive", "failed":
				active = append(active, false)
			default:
				return fmt.Errorf("service %s is transitioning; retry later", unit)
			}
		}
		return json.NewEncoder(os.Stdout).Encode(serviceState{active[0], active[1]})
	case "stop":
		if _, err := serviceCommand("stop", units[0], units[1]); err != nil {
			return err
		}
	case "restore":
		for index, wanted := range []bool{request.Services.Samba, request.Services.SFTPGo} {
			action := "stop"
			if wanted {
				action = "start"
			}
			if _, err := serviceCommand(action, units[index]); err != nil {
				return err
			}
			if wanted {
				if err := waitServiceReady(units[index]); err != nil {
					return err
				}
			}
		}
	default:
		return errors.New("invalid service action")
	}
	return json.NewEncoder(os.Stdout).Encode(request.Services)
}

func controlServices(action string, services serviceState) (serviceState, error) {
	data, err := json.Marshal(serviceRequest{action, services})
	if err != nil {
		return serviceState{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "sudo", "-n", "/usr/local/bin/control", "service-control")
	command.Stdin = bytes.NewReader(data)
	output, err := command.CombinedOutput()
	if err != nil {
		return serviceState{}, fmt.Errorf("service helper: %w: %s", err, output)
	}
	var result serviceState
	if err := json.Unmarshal(output, &result); err != nil {
		return result, err
	}
	return result, nil
}

// Type=simple service activation precedes socket binding. Wait for the actual
// configured listeners before reporting a save (or rollback) as complete.
func waitServiceReady(unit string) error {
	endpoints, err := serviceEndpoints(unit)
	if err != nil {
		return err
	}
	return waitForListeners(unit, endpoints, 15*time.Second)
}

func waitForListeners(unit string, endpoints []string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		ready := true
		for _, endpoint := range endpoints {
			connection, err := net.DialTimeout("tcp", endpoint, 200*time.Millisecond)
			if err != nil {
				ready = false
				break
			}
			connection.Close()
		}
		if ready {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service listeners not ready: %s", unit)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func serviceEndpoints(unit string) ([]string, error) {
	endpoints := []string{}
	if unit == "unified-samba.service" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// Any configuration/path inspection done by testparm also stays UID 1000.
		output, err := exec.CommandContext(ctx, "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "testparm", "-s", "--parameter-name=smb ports").Output()
		if err != nil {
			return nil, fmt.Errorf("read Samba listener configuration: %w", err)
		}
		for _, value := range strings.Fields(string(output)) {
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return nil, errors.New("invalid Samba listener port")
			}
			endpoints = append(endpoints, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		}
	} else if unit == "unified-sftpgo.service" {
		data, err := os.ReadFile("/etc/unified-validation/sftpgo/sftpgo.json")
		if err != nil {
			return nil, err
		}
		var configuration map[string]struct {
			Bindings []struct {
				Port    int    `json:"port"`
				Address string `json:"address"`
			} `json:"bindings"`
		}
		if err := json.Unmarshal(data, &configuration); err != nil {
			return nil, err
		}
		for _, protocol := range []string{"sftpd", "webdavd", "httpd"} {
			for _, binding := range configuration[protocol].Bindings {
				if binding.Port == 0 {
					continue
				}
				if binding.Port < 0 || binding.Port > 65535 {
					return nil, errors.New("invalid SFTPGo listener port")
				}
				address := binding.Address
				if address == "" || address == "0.0.0.0" || address == "::" {
					address = "127.0.0.1"
				}
				endpoints = append(endpoints, net.JoinHostPort(address, strconv.Itoa(binding.Port)))
			}
		}
	} else {
		return nil, errors.New("unknown service")
	}
	if len(endpoints) == 0 {
		return nil, errors.New("no file-service listeners configured")
	}
	return endpoints, nil
}
