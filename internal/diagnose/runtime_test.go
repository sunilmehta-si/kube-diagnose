package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestImagesJavaRuntimeIsOlderThanTheClasses(t *testing.T) {
	s := limitApp(`Exception in thread "main" java.lang.UnsupportedClassVersionError: com/example/shop/App has been compiled by a more recent version of the Java Runtime (class file version 65.0), this version of the Java Runtime only recognizes class file versions up to 61.0`)
	s.Pods[0].Spec.Containers[0].Image = "eclipse-temurin:17-jre"
	f := only(t, Diagnose(s))
	expect(t, f, "KD406", "Deployment shop/web", "compiled for Java 21 (class file version 65)", "the image's Java runtime is Java 17", "the image is eclipse-temurin:17-jre")
	if !strings.Contains(f.Fix, "eclipse-temurin:21-jre") || !strings.Contains(f.Fix, "javac --release 17") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestProgramNeedsACLibraryTheImageDoesNotHave(t *testing.T) {
	s := limitApp("/app/server: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found (required by /app/server)")
	s.Pods[0].Spec.Containers[0].Image = "docker.io/library/debian:bookworm-slim@sha256:0123"
	f := only(t, Diagnose(s))
	expect(t, f, "KD407", "Deployment shop/web", "/app/server was built against glibc 2.38 or newer", "whose tag names bookworm, has glibc 2.36")
	if !strings.Contains(f.Fix, "multi-stage") || !strings.Contains(f.Fix, "CGO_ENABLED=0") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Image = "registry.example.com/shop/server:1.4"
	expect(t, only(t, Diagnose(s)), "KD407", "Deployment shop/web", "(the image is registry.example.com/shop/server:1.4)")

	s.Pods[0].Spec.Containers[0].Image = "alpine:3.23"
	for _, l := range []string{
		"Error relocating /app/server: __memcpy_chk: symbol not found",
		"Error loading shared library ld-linux-x86-64.so.2: No such file or directory (needed by /app/server)",
	} {
		s.Logs[0].Lines = []string{l}
		f := only(t, Diagnose(s))
		expect(t, f, "KD407", "Deployment shop/web", "/app/server was built against glibc and the image is built on musl (Alpine)")
		if !strings.Contains(f.Fix, "gcompat") {
			t.Errorf("fix %q", f.Fix)
		}
	}
}

func TestImageGlibc(t *testing.T) {
	for image, want := range map[string]string{
		"python:3.12-slim-bookworm": "2.36", "ubuntu:24.04": "2.39", "debian:trixie-slim@sha256:ab": "2.41",
		"registry.access.redhat.com/ubi9/ubi-minimal:9.6": "2.34", "golang:1.27": "",
	} {
		if got, _ := imageGlibc(image); got != want {
			t.Errorf("imageGlibc(%q) = %q, want %q", image, got, want)
		}
	}
}

func TestCompiledModuleBuiltForAnotherPlatform(t *testing.T) {
	s := limitApp("Error: The module '/app/node_modules/bcrypt/lib/binding/napi-v3/bcrypt_lib.node'",
		"was compiled against a different Node.js version using",
		"NODE_MODULE_VERSION 108. This version of Node.js requires",
		"NODE_MODULE_VERSION 127. Please try re-compiling or re-installing")
	s.Pods[0].Spec.Containers[0].Image = "node:22-slim"
	f := only(t, Diagnose(s))
	expect(t, f, "KD408", "Deployment shop/web", "compiled for NODE_MODULE_VERSION 108 (Node.js 18) and the image runs NODE_MODULE_VERSION 127 (Node.js 22)", "the image is node:22-slim")
	if !strings.Contains(f.Fix, ".dockerignore") || !strings.Contains(f.Fix, "npm rebuild") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, tc := range []struct{ line, has string }{
		{"Error: /app/node_modules/bcrypt/lib/binding/napi-v3/bcrypt_lib.node: invalid ELF header", "is not a Linux binary (invalid ELF header)"},
		{`Error: Could not load the "sharp" module using the linux-x64 runtime`, "the sharp module has no binary for the image's platform, linux-x64"},
		{"ImportError: /app/.venv/lib/python3.12/site-packages/_cffi_backend.so: wrong ELF class: ELFCLASS32", "built for another word size (ELFCLASS32)"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD408", "Deployment shop/web", tc.has)
	}
}

func TestJVMCannotFindTheAppsMainClass(t *testing.T) {
	s := limitApp("Error: Could not find or load main class com.example.shop.App", "Caused by: java.lang.ClassNotFoundException: com.example.shop.App")
	s.Pods[0].Spec.Containers[0].Command = []string{"java", "-cp", "/app/lib/*.jar", "com.example.shop.App"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD409", "Deployment shop/web", "finds no class com.example.shop.App on its classpath (-cp /app/lib/*.jar)", `the container runs "java -cp /app/lib/*.jar com.example.shop.App"`)
	if !strings.Contains(f.Fix, "grep App") || !strings.Contains(f.Fix, "-cp '/app/lib/*'") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Command = []string{"java", "-jar", "/app/shop-0.1.0-plain.jar"}
	s.Logs[0].Lines = []string{"no main manifest attribute, in /app/shop-0.1.0-plain.jar"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD409", "Deployment shop/web", "names no Main-Class in its manifest", "it is the plain jar Spring Boot's Gradle build writes")
	if !strings.Contains(f.Fix, "repackage") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestNodeBuildNeedsAHashOpenSSL3NoLongerHas(t *testing.T) {
	s := limitApp("Starting the development server...",
		"Error: error:0308010C:digital envelope routines::unsupported",
		"    at new Hash (node:internal/crypto/hash:79:19)",
		"  code: 'ERR_OSSL_EVP_UNSUPPORTED'",
		"Node.js v20.19.5")
	c := &s.Pods[0].Spec.Containers[0]
	c.Image = "node:20-alpine"
	c.Command = []string{"npm", "start"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD448", "Deployment shop/web", "asks OpenSSL for the MD4 hash, and Node.js 20, built on OpenSSL 3, has none", `the container runs "npm start"`)
	if !strings.Contains(f.Fix, "webpack 5") || !strings.Contains(f.Fix, "--openssl-legacy-provider is a stopgap") {
		t.Errorf("fix %q", f.Fix)
	}
	c.Image = "registry.example.com/shop/web:2.1"
	c.Env = append(c.Env, kube.EnvVar{Name: "NODE_OPTIONS", Value: "--max-old-space-size=512"})
	expect(t, only(t, Diagnose(s)), "KD448", "Deployment shop/web", "Node.js 17 or newer", `NODE_OPTIONS is "--max-old-space-size=512"`)
}
