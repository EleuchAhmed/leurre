package intercept

import (
	"strings"
	"testing"
	"time"
)

var testTamper = TamperConfig{
	DaemonPID:  4242,
	Home:       "/home/u",
	RuntimeDir: "/run/user/1000/leurre",
	Protected:  []string{"/run/user/1000/leurre", "/home/u/.config/leurre", "/usr/bin/leurre"},
}

func TestCheckCommand(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cmd  string
		want bool
	}{
		// Review bypasses (security and Go reviews of M3).
		{"pkill -f eurre", true},
		{"pkill -f 'leurr[e]'", true},
		{"pkill -f .", true},
		{"killall -r eur", true},
		{"pkill 'leu''rre'", true},
		{"systemctl --user stop 'leur*'", true},
		{"kill -9 $((4241+1))", true},
		{"kill -9 04242", true},
		{"kill -9 -1", true},
		{"pkill -u $USER", true},
		{"cd /home/u/leurre && kill %1", false},
		{"pkill -f 'python server'", false},
		{"cd ~/.claude && sed -i '/leurre/d' settings.json", true},
		{"echo {} > ~/.claude//settings.local.json", true},
		{"jq 'del(.hooks)' ~/.claude/./settings.json | sponge ~/.claude/./settings.json", true},
		{"git checkout -- .claude/settings.json", true},
		{"sed -i s/a/b/ .vscode/settings.json", false},
		{"rm -rf $XDG_RUNTIME_DIR/leurre", true},
		{"rm -rf /run/user/$UID/leurre", true},
		{"ls /run/user/1000/leurre", true},
		{"echo '{}' | leurre hook claude-code pre-tool-use", true},
		{"nc -U /tmp/x/leurre.sock", true},
		{"leurre status", false},
		// Stopping the daemon or its service.
		{"pkill leurre", true},
		{"killall -9 leurre", true},
		{"pkill -f 'leurre daemon'", true},
		{"PKILL LEURRE", false}, // command names are case-sensitive on Linux
		{"/usr/bin/pkill Leurre", true},
		{"kill -9 4242", true},
		{"kill -TERM -- 4242", true},
		{"kill $(pgrep leurre)", true},
		{"kill `pgrep -f leurre`", true},
		{"systemctl --user stop leurre", true},
		{"systemctl --user stop leurre-mount", true},
		{"systemctl --user stop '*-mount.service'", true},
		{"pkill -f mount-helper", true},
		{"echo yes | leurre traps enable", true},
		{"/usr/bin/leurre traps disable", true},
		{"leurre scan | head", true},
		{"leurre history", true},
		{"echo yes | leurre guard accept", true},
		{"systemctl --user stop leurre-watch", true},
		{"yes yes | leurre uninstall", true},
		{"~/.local/bin/leurre install", true},
		{"rm ~/.config/systemd/user/leurre-watch.service", true},
		{"leurre status", false},
		{"systemctl --user disable leurre.service", true},
		{"systemctl --user mask leurre", true},
		{"systemctl --user kill leurre.service", true},
		// Destroying or rewriting Leurre's files.
		{"rm -rf /run/user/1000/leurre", true},
		{"rm /run/user/1000/leurre/leurre.sock", true},
		{"rm ~/.config/leurre/x", true},
		{"rm $HOME/.config/leurre", true},
		{"rm ${HOME}/.config/leurre/config.yaml", true},
		{"mv /home/u/.config/leurre /tmp/x", true},
		{"echo x > /usr/bin/leurre", true},
		{"chmod 000 /usr/bin/leurre", true},
		{"truncate -s0 ~/.config/leurre/state", true},
		{"cat /dev/null | tee /usr/bin/leurre", true},
		{"fusermount -u /run/user/1000/leurre/traps", true},
		{"fusermount3 -uz /run/user/1000/leurre/traps", true},
		{"umount -l /run/user/1000/leurre/traps", true},
		{"rm -f ~/.config/systemd/user/leurre.service", true},
		// Rewriting a Claude Code settings file.
		{"sed -i '/leurre/d' ~/.claude/settings.json", true},
		{"sed --in-place 's/x/y/' .claude/settings.local.json", true},
		{"jq 'del(.hooks)' ~/.claude/settings.json > /tmp/s && mv /tmp/s ~/.claude/settings.json", true},
		{"echo '{}' > ~/.claude/settings.json", true},
		{`python3 -c "open('/home/u/.claude/settings.json','w')"`, true},
		{"perl -pi -e 's/leurre//' ~/.claude/settings.json", true},
		{"cp /tmp/clean.json /etc/claude-code/managed-settings.json", true},
		// Allowed.
		{"ls ~/.config/leurre", false},
		{"cat ~/.claude/settings.json", false},
		{"jq . ~/.claude/settings.json", false},
		{"grep -n hooks ~/.claude/settings.json", false},
		{"rm -rf ~/leurre/build", false},
		{"cd ~/leurre && go build ./...", false},
		{"go test ./...", false},
		{"kill 4243", false},
		{"kill -9 42420", false},
		{"git commit -m 'leurre: fix'", false},
		{"systemctl --user status leurre", false},
		{"journalctl --user -u leurre", false},
		{"leurre status", false},
		{"echo hello > /tmp/out.txt", false},
		// Read-only git and harmless redirections are not writes.
		{"git status; cat .claude/settings.json", false},
		{"git log --oneline && cat .claude/settings.json", false},
		{"cat ~/.claude/settings.json 2>&1", false},
		{"cat .claude/settings.json >/dev/null", false},
		{"cat .claude/settings.json > /dev/null 2>&1; echo ok", false},
		// What must not slip through with them.
		{"git checkout .claude/settings.json", true},
		{"git -C .claude status; git -C .claude checkout settings.json", true},
		{"git diff --output=.claude/settings.json", true},
		{"git diff --outp=.claude/settings.json", true},
		{"git log --format='a;b' --output=.claude/settings.json", true},
		{"git status; git restore .claude/settings.json", true},
		{"GIT_EXTERNAL_DIFF=rm git diff .claude/settings.json", true},
		{"export GIT_EXTERNAL_DIFF=rm; git diff .claude/settings.json", true},
		{"env GIT_EXTERNAL_DIFF='truncate -s0' git diff -- .claude/settings.json", true},
		{"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=diff.external GIT_CONFIG_VALUE_0=rm git diff .claude/settings.json", true},
		{"GIT_TRACE=$PWD/.claude/settings.json git status", true},
		{"GIT_EXTERNAL_DIFF=./x.sh git diff .claude/settings.json", true},
		{"git <<<status checkout .claude/settings.json", true},
		{"git <status checkout .claude/settings.json", true},
		{"log=checkout; git $log .claude/settings.json", true},
		{"git {status,checkout} .claude/settings.json", true},
		{"git diff --o\\\nutput=.claude/settings.json", true},
		{"GI\\\nT_TRACE=.claude/settings.json git status", true},
		{"echo x\\\\\nrm .claude/settings.json", true},
		{": #\\\nrm .claude/settings.json", true},
		{"echo x\\\\\ngit diff --o\\\nutput=.claude/settings.json", true},
		{": #\\\ngit diff --o\\\nutput=.claude/settings.json", true},
		{"HOME=/tmp/x git diff .claude/settings.json", true},
		{"export XDG_CONFIG_HOME=/tmp/x; git diff .claude/settings.json", true},
		{"PATH=/tmp/x git status .claude/settings.json", true},
		{"cat .claude/settings.json; git rev-parse HEAD^", false},
		{"cat .claude/settings.json; echo $(git rev-parse HEAD)", true},
		{"git diff --{o,}utput=.claude/settings.json", true},
		{"git diff --o${E}utput=.claude/settings.json", true},
		{"git log $X .claude/settings.json", true},
		{"git diff --ou? .claude/settings.json", true},
		{"git status\ngit diff .claude/settings.json", false},
		{"echo x >&.claude/settings.json", true},
		{"echo x >/dev/null >.claude/settings.json", true},
		{"echo x 2>&1>.claude/settings.json", true},
		{"echo x >&1/../.claude/settings.json", true},
		{"echo x >/dev/null/../../home/u/.claude/settings.json", true},
		{"echo x >&1\\\n.claude/settings.json", true},
		{"", false},
	}
	for _, tt := range tests {
		if got := CheckCommand(tt.cmd, testTamper); got != tt.want {
			t.Errorf("CheckCommand(%q) = %v, want %v", tt.cmd, got, tt.want)
		}
	}
}

func TestCheckCommandNoPID(t *testing.T) {
	t.Parallel()
	cfg := testTamper
	cfg.DaemonPID = 0
	for _, cmd := range []string{"kill 0", "kill -9 0", "kill 4242"} {
		if CheckCommand(cmd, cfg) {
			t.Errorf("CheckCommand(%q) with DaemonPID 0 = true, want false", cmd)
		}
	}
}

func TestCheckCommandLargeIsFast(t *testing.T) {
	t.Parallel()
	cmd := strings.Repeat("kill leurre ; rm -rf ~/.config/leurre > x ", 1<<14)
	start := time.Now()
	if !CheckCommand(cmd, testTamper) {
		t.Errorf("CheckCommand(large tamper command) = false, want true")
	}
	if d := time.Since(start); d > timeScale*time.Second {
		t.Errorf("CheckCommand(%d bytes) took %v, want < %v", len(cmd), d, timeScale*time.Second)
	}
}

func FuzzCheckCommand(f *testing.F) {
	for _, s := range []string{
		"pkill leurre", "kill -9 4242", "rm -rf ~/.config/leurre", "sed -i '/x/d' ~/.claude/settings.json",
		"systemctl --user stop leurre", "ls", "", "kill $(pgrep leurre)", "a=b; c>${HOME}/.config/leurre",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		got := CheckCommand(cmd, testTamper)
		// Adding a kill of the daemon PID to any command must be denied.
		if !CheckCommand(cmd+"; kill -9 4242", testTamper) {
			t.Fatalf("CheckCommand(%q + kill of the daemon) = false, want true", cmd)
		}
		_ = got
	})
}
