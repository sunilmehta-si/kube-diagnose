package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// The services an app depends on besides its database (KD418 and on): a cache, a message broker, object storage, a
// search engine. Each answers the app and refuses what it asks, in words its server and client libraries print.

// reRedisNoWrite is Redis (or Valkey) refusing writes: out of memory under maxmemory with the noeviction policy, or
// unable to save its snapshot to disk with stop-writes-on-bgsave-error on.
var reRedisNoWrite = regexp.MustCompile(`OOM command not allowed when used memory > 'maxmemory'` +
	`|(MISCONF) (?:Redis|Valkey) is configured to save RDB snapshots, but it's currently unable to persist to disk`)

// serverFlag is the value a server's command line or args give a setting, as --name value or --name=value.
func serverFlag(c kube.Container, name string) string {
	args := append(append([]string{}, c.Command...), c.Args...)
	var words []string
	for _, a := range args {
		words = append(words, strings.Fields(a)...)
	}
	for i, w := range words {
		if v, ok := strings.CutPrefix(w, "--"+name+"="); ok {
			return strings.Trim(v, `"'`)
		}
		if w == "--"+name && i+1 < len(words) {
			return strings.Trim(words[i+1], `"'`)
		}
	}
	return ""
}

// redisNoWrite is KD418: the app's write is refused by Redis, which answers and will not store it: it is full and
// may not evict, or its last snapshot failed and it stops writes until one succeeds.
func redisNoWrite(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reRedisNoWrite)
	if m == nil {
		return nil
	}
	rp, rc, found := dbPod(ix, p, line, "Redis")
	var cause, fix, key string
	if m[1] == "" {
		key = "redisoom"
		cause = fmt.Sprintf("container %s exits because Redis refuses its write: it holds maxmemory of data and its policy lets it evict nothing (noeviction, the default), so every write that needs memory fails", cs.Name)
		fix = "If Redis is a cache, let it evict (maxmemory-policy allkeys-lru, or volatile-lru for keys with a TTL); if it must keep everything, raise maxmemory and the container's memory limit together (maxmemory below the limit, which also holds Redis's own overhead); and give keys a TTL."
		if found {
			mm, pol := serverFlag(rc, "maxmemory"), serverFlag(rc, "maxmemory-policy")
			cause += fmt.Sprintf("; the Redis pod %s", rp.Metadata.Name)
			switch {
			case mm != "" && pol != "":
				cause += fmt.Sprintf(" runs with --maxmemory %s and --maxmemory-policy %s", mm, pol)
			case mm != "":
				cause += fmt.Sprintf(" runs with --maxmemory %s and no eviction policy, so noeviction", mm)
			default:
				cause += " sets maxmemory in its config file"
			}
			if l := rc.Resources.Limits["memory"]; l != "" {
				cause += fmt.Sprintf(", in a memory limit of %s", l)
			}
		}
	} else {
		key = "redismisconf"
		cause = fmt.Sprintf("container %s exits because Redis refuses its write: its last snapshot to disk failed, and with stop-writes-on-bgsave-error (on by default) it takes no write until a save succeeds", cs.Name)
		fix = "Make Redis's data directory writable with room to spare (read Redis's own log for the save's error: a read-only volume, a full disk, or fork failing for want of memory); writes resume after the next save succeeds. For a cache that need not persist, turn snapshots off (save \"\")."
		if found {
			dir := serverFlag(rc, "dir")
			if dir == "" {
				dir = "/data"
			}
			cause += fmt.Sprintf("; the Redis pod %s saves to %s", rp.Metadata.Name, dir)
			for _, vm := range rc.VolumeMounts {
				if strings.TrimSuffix(vm.MountPath, "/") != strings.TrimSuffix(dir, "/") {
					continue
				}
				for _, v := range rp.Spec.Volumes {
					if v.Name == vm.Name && (vm.ReadOnly || v.AlwaysReadOnly()) {
						cause += fmt.Sprintf(", where it mounts volume %s read-only", v.Name)
						fix = fmt.Sprintf("Mount volume %s writable at %s in the Redis pod (drop readOnly), or point --dir at a writable volume; writes resume after the next save succeeds.", v.Name, dir)
					}
				}
			}
		}
	}
	if found {
		ev = append(ev, Evidence{Object: rp.Ref(), What: fmt.Sprintf("the Redis pod %s's command, limits and mounts", rp.Metadata.Name),
			Command: cmdGet("pod", rp.Metadata.Namespace, rp.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")]}`, rc.Name))})
	}
	return newProblem(p, cs.Name, "KD418", "Redis refuses the app's writes", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix, ev...)
}
