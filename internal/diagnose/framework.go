package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// A web framework's settings that it will not start without, and whose messages name no variable that a generic
// rule could read.

// reSecretKey is a framework that refuses to start without the key it signs sessions and encrypts with: Django's
// SECRET_KEY, Rails' secret_key_base (or the master key that decrypts its credentials), Laravel's APP_KEY.
var reSecretKey = regexp.MustCompile(`(The SECRET_KEY setting must not be empty)` +
	"|(Missing [`']?secret_key_base[`']? for '(\\w+)' environment)" +
	`|(Missing encryption key to decrypt file with)` +
	`|(ActiveSupport::MessageEncryptor::InvalidMessage)` +
	`|(No application encryption key has been specified)`)

// frameworkKey is what each framework reads its key from, by default.
var frameworkKey = []struct{ framework, variable, generate string }{
	{"Django", "DJANGO_SECRET_KEY", "python -c 'import secrets; print(secrets.token_urlsafe(50))'"},
	{"Rails", "SECRET_KEY_BASE", "bin/rails secret"},
	{"Rails", "RAILS_MASTER_KEY", "the config/master.key the credentials were encrypted with"},
	{"Rails", "RAILS_MASTER_KEY", "the config/master.key the credentials were encrypted with"}, // a wrong key
	{"Laravel", "APP_KEY", "php artisan key:generate --show"},
}

// secretKeyMissing is KD455: a web framework will not start without its secret key, or with the wrong one.
func secretKeyMissing(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reSecretKey)
	if m == nil {
		return nil
	}
	which := 0
	for i, g := range []string{m[1], m[2], m[4], m[5], m[6]} {
		if g != "" {
			which = i
		}
	}
	k := frameworkKey[which]
	c, _ := containerSpec(p, cs.Name)
	var cause, fix string
	switch which {
	case 0:
		cause = fmt.Sprintf("container %s exits because Django's SECRET_KEY setting is empty: the settings read it from the environment (often %s or SECRET_KEY), and the container does not set it", cs.Name, k.variable)
	case 1:
		cause = fmt.Sprintf("container %s exits because Rails has no secret_key_base for its %s environment: it reads SECRET_KEY_BASE, or the credentials file that RAILS_MASTER_KEY decrypts, and the container sets neither", cs.Name, m[3])
	case 2:
		cause = fmt.Sprintf("container %s exits because Rails cannot decrypt its credentials: there is no master key, neither RAILS_MASTER_KEY nor config/master.key, which is kept out of the image", cs.Name)
	case 3:
		cause = fmt.Sprintf("container %s exits because Rails cannot decrypt its credentials with the master key it was given: RAILS_MASTER_KEY is not the key config/credentials.yml.enc was encrypted with", cs.Name)
	default:
		cause = fmt.Sprintf("container %s fails because Laravel has no APP_KEY, the key it encrypts sessions and cookies with", cs.Name)
	}
	fix = fmt.Sprintf("Put the key in a Secret and set %s from it (env valueFrom secretKeyRef, or envFrom); generate one with %s. Keep it out of the image, and the same across replicas and rollouts, or sessions break.", k.variable, k.generate)
	if which == 3 {
		fix = "Set RAILS_MASTER_KEY from a Secret holding the config/master.key that matches the credentials file in the image (or the environment's key for config/credentials/<env>.yml.enc); re-encrypt the credentials if that key is lost."
	}
	names, known := envNames(ix, p, c)
	var set []string
	for _, n := range names {
		u := strings.ToUpper(n)
		if strings.Contains(u, "SECRET_KEY") || u == "RAILS_MASTER_KEY" || u == "APP_KEY" {
			set = append(set, n)
		}
	}
	switch {
	case which == 3:
	case len(set) > 0:
		cause += fmt.Sprintf("; the container sets %s, which the framework does not read (or which is empty)", strings.Join(set, ", "))
	case known:
		if src := namespaceKeyHolder(ix, p.Metadata.Namespace, k.variable); src != "" {
			cause += fmt.Sprintf("; %s of the namespace has key %s, and the container does not load it", src, k.variable)
			fix = fmt.Sprintf("Load %s in container %s: an env entry with valueFrom for key %s, or envFrom.", src, cs.Name, k.variable)
		}
	}
	return newProblem(p, cs.Name, "KD455", "Web framework has no secret key to start with", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "secretkey|"+k.framework, fix, append(ev, envEvidence(p, cs.Name))...)
}
