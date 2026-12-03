package runner

import "os/exec"

func Run(command string) ([]byte, error) {
	return exec.Command("sh", "-c", command).Output()
}
