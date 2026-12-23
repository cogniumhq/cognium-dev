# The container image the CI, engine-bench, rc-tag and release-readiness jobs
# run in. It is never built: it exists so Dependabot's docker updater can watch
# the image, because Dependabot does not read the `container:` blocks of
# workflow files.
#
# Bump path: Dependabot opens a pull request that moves the digest below. Copy
# the new `node:22-bookworm@sha256:…` reference into every `image:` line in
# .github/workflows/ in the same pull request; scripts/ci-image.test.mjs fails
# until they match. By hand, the digest of the multi-arch index is
#   docker buildx imagetools inspect node:22-bookworm --format '{{json .Manifest.Digest}}'
FROM node:22-bookworm@sha256:9e8b1147e80ab337b0f2f41bfac690fea276ca07260da6131096cee403152d63
