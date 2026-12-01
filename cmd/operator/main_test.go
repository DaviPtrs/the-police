package main

import "testing"

// Basic behaviour: the expected path of each function.

func TestListenAddress(t *testing.T) {
	tests := []struct {
		port    string
		want    string
		wantErr bool
	}{
		{port: "8080", want: ":8080"},
		{port: "65535", want: ":65535"},
		{port: "0", wantErr: true},
		{port: "65536", wantErr: true},
		{port: ":8080", wantErr: true},
		{port: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.port, func(t *testing.T) {
			got, err := listenAddress(tt.port)
			if tt.wantErr {
				if err == nil {
					t.Errorf("listenAddress(%q) = %q, want an error", tt.port, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("listenAddress(%q) = %q, %v, want %q", tt.port, got, err, tt.want)
			}
		})
	}
}
