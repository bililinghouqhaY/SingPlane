package service

import "testing"

func TestRuleMirrorPublicFilesOnly(t *testing.T) {
	const github = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/"
	const cdn = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/"
	for _, side := range []struct{ from, to, target string }{{github, cdn, "jsdelivr"}, {cdn, github, "github"}} {
		for _, path := range []string{"geo/geosite/cn.mrs", "geo/geoip/CN_2@x-y.z.mrs"} {
			if got := ruleMirror(side.from+path, side.target); got != side.to+path {
				t.Errorf("public file %q mapped to %q", path, got)
			}
		}
		for _, path := range []string{"geo/geosite/cn.mrs?signature=test", "geo/geosite/cn.mrs?", "geo/geosite/cn.mrs#frag",
			"geo/geosite/cn.mrs#", "geo/geosite/cn%2Emrs", "geo/geosite/private/cn.mrs", "geo/other/cn.mrs",
			"geo/geosite/../geoip/cn.mrs", "geo/geosite/cn.yaml", "geo/geosite/.hidden.mrs"} {
			raw := side.from + path
			if got := ruleMirror(raw, side.target); got != raw {
				t.Errorf("changed %q to %q", raw, got)
			}
		}
	}
	for _, raw := range []string{"https://user@raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs",
		"https://raw.githubusercontent.com.example/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs", "%invalid"} {
		if got := ruleMirror(raw, "jsdelivr"); got != raw {
			t.Errorf("changed %q to %q", raw, got)
		}
	}
}
