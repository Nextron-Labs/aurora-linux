//go:build linux

package ebpf

import "testing"

func TestMountsHaveTracefs(t *testing.T) {
	tests := []struct {
		name   string
		mounts string
		want   bool
	}{
		{
			name: "systemd host",
			mounts: "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n" +
				"tracefs /sys/kernel/tracing tracefs rw,nosuid,nodev,noexec,relatime 0 0\n",
			want: true,
		},
		{
			name:   "bind-mounted elsewhere",
			mounts: "nodev /host/tracing tracefs rw,relatime 0 0\n",
			want:   true,
		},
		{
			name: "privileged container without tracefs",
			mounts: "overlay / overlay rw,relatime 0 0\n" +
				"sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n" +
				"bpf /sys/fs/bpf bpf rw,relatime 0 0\n",
			want: false,
		},
		{
			name:   "path named tracefs is not a tracefs mount",
			mounts: "/dev/sda1 /tracefs ext4 rw 0 0\n",
			want:   false,
		},
		{name: "empty", mounts: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mountsHaveTracefs([]byte(tt.mounts)); got != tt.want {
				t.Fatalf("mountsHaveTracefs() = %v, want %v", got, tt.want)
			}
		})
	}
}
