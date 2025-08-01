package main

import (
	"bytes"
	"cpro/mincom/models"
	"errors"
	"flag"
	"fmt"
	"github.com/xxjwxc/gowp/workpool"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strings"
)

const (
	emptyCertListCode = 44
	defaultStore      = "mRoot"
	defaultSrc        = "https://e-trust.gosuslugi.ru/app/scc/portal/api/v1/portal/ca/getxml"
	defaultStates     = "действует"
	poolSize          = 100
	certPerm          = 0600
)

var (
	store          string
	src            string
	validStatesStr string
	validStates    map[string]any
)

func init() {
	flag.StringVar(&store, "store", defaultStore, "certmgr store")
	flag.StringVar(&src, "src", defaultSrc, "certs source url")
	flag.StringVar(&validStatesStr, "valid-states", defaultStates, "valid states separated by comma")

	flag.Parse()

	if store == "" {
		onError(errors.New("no store provided"))
	}

	if src == "" {
		onError(errors.New("no src provided"))
	}

	validStates = make(map[string]any)

	for _, s := range strings.Split(validStatesStr, ",") {
		validStates[s] = nil
	}
}

func main() {
	// ---
	switch runtime.GOOS {
	case "windows":
		onError(errors.New("unsupported runtime"))
	}

	if os.Geteuid() != 0 {
		onError(errors.New("must run as root"))
	}

	mgr, err := findBin("/opt/cprocsp", "certmgr")
	if err != nil {
		onError(err)
	}

	fmt.Printf("mgr: %s\n", *mgr)

	// ---
	installed, err := getInstalled(*mgr)
	if err != nil {
		onError(err)
	}

	fmt.Printf("found installed: %v\n", len(installed))

	// ---
	resp, err := http.Get(src)
	if err != nil {
		onError(err)
	}

	defer func() {
		if err = resp.Body.Close(); err != nil {
			onError(err)
		}
	}()

	if resp.StatusCode != 200 {
		onError(errors.New(fmt.Sprintf("bad src status code: %d", resp.StatusCode)))
	}

	fmt.Printf("data downloaded, parsing...\n")

	// ---
	data, err := models.DecodeData(resp.Body, installed, validStates)
	if err != nil {
		onError(err)
	}

	fmt.Printf("to install: %v\nto uninstall: %v\n", len(data.ToInstall), len(data.ToUninstall))

	// ---
	for i, cert := range data.ToUninstall {
		if err := runCmdNoOutput(*mgr, "-delete", "-store", store, "-thumbprint", cert); err != nil {
			onError(err)
		}

		fmt.Printf("uninstalled %s (%v/%v)\n", cert, i+1, len(data.ToUninstall))
	}

	// ---
	if len(data.ToInstall) != 0 {
		tmp, err := os.MkdirTemp("", "")
		if err != nil {
			onError(err)
		}

		defer func() {
			if err := os.RemoveAll(tmp); err != nil {
				onError(err)
			}
		}()

		wp := workpool.New(poolSize)
		for i := range data.ToInstall {
			i := i

			wp.Do(func() error {
				return os.WriteFile(path.Join(tmp, data.ToInstall[i].Thumbprint), data.ToInstall[i].Data, certPerm)
			})
		}

		if err := wp.Wait(); err != nil {
			onError(err)
		}

		fmt.Printf("certs copied\n")

		// cryptopro locks cert container on install/deletion, no need for concurrency
		for i, cert := range data.ToInstall {
			if err := runCmdNoOutput(*mgr, "-inst", "-store", store, "-file", path.Join(tmp, cert.Thumbprint)); err != nil {
				onError(err)
			}

			fmt.Printf("installed %s (%v/%v)\n", cert.Thumbprint, i+1, len(data.ToInstall))
		}
	}

	fmt.Printf("done\n")
}

func getInstalled(bin string) (map[string]any, error) {
	list := exec.Command(bin, "-list", "-store", store)
	grep := exec.Command("grep", "SHA1")

	r, w := io.Pipe()
	list.Stdout = w
	grep.Stdin = r

	var buffer bytes.Buffer
	grep.Stdout = &buffer

	if err := list.Start(); err != nil {
		return nil, err
	}

	if err := grep.Start(); err != nil {
		return nil, err
	}

	if err := list.Wait(); err != nil {
		var exitError *exec.ExitError

		if errors.As(err, &exitError) && exitError.ExitCode() == emptyCertListCode {
			return make(map[string]any), nil
		}

		return nil, err
	}

	if err := w.Close(); err != nil {
		return nil, err
	}
	
	if err := grep.Wait(); err != nil {
		return nil, err
	}

	result := make(map[string]any)

	for _, line := range strings.Split(buffer.String(), "\n") {
		split := strings.Split(line, ":")
		result[strings.ToLower(strings.TrimSpace(split[len(split)-1]))] = nil
	}

	return result, nil
}

func findBin(dir, name string) (*string, error) {
	cmd := exec.Command("find", dir, "-name", name)
	stdout, err := cmd.Output()

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil, fmt.Errorf("%s not found", name)
		}

		return nil, err
	}

	p := strings.Trim(string(stdout), "\n")
	return &p, nil
}

func runCmdNoOutput(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	stdErr := &bytes.Buffer{}

	cmd.Stderr = stdErr

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return fmt.Errorf("%v exited with code %v: %s", name, exitErr.ExitCode(), stdErr.String())
		}

		return err
	}

	return nil
}

func onError(err error) {
	fmt.Println(err)
	os.Exit(1)
}
