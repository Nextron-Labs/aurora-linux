#!/usr/bin/env bash
set -euo pipefail

: "${VERSION:?VERSION is required}"
: "${GOARCH:?GOARCH is required}"
: "${BINARY_PATH:?BINARY_PATH is required}"
: "${SIGMA_REPO_DIR:?SIGMA_REPO_DIR is required}"
UTILITY_BINARY_PATH="${UTILITY_BINARY_PATH:-}"

DIST_DIR="${DIST_DIR:-dist}"
normalized_version="${VERSION#v}"
PACKAGE_NAME="aurora-linux-v${normalized_version}-linux-${GOARCH}"
ARCHIVE_NAME="${PACKAGE_NAME}.tar.gz"

if [[ ! -f "${BINARY_PATH}" ]]; then
	echo "binary not found at ${BINARY_PATH}" >&2
	exit 1
fi

if [[ -n "${UTILITY_BINARY_PATH}" && ! -f "${UTILITY_BINARY_PATH}" ]]; then
	echo "utility binary not found at ${UTILITY_BINARY_PATH}" >&2
	exit 1
fi

if [[ ! -d "${SIGMA_REPO_DIR}/rules/linux" ]]; then
	echo "Sigma rules directory not found at ${SIGMA_REPO_DIR}/rules/linux" >&2
	exit 1
fi

if [[ ! -f "resources/iocs/filename-iocs.txt" ]]; then
	echo "IOC file not found at resources/iocs/filename-iocs.txt" >&2
	exit 1
fi
if [[ ! -f "resources/iocs/c2-iocs.txt" ]]; then
	echo "IOC file not found at resources/iocs/c2-iocs.txt" >&2
	exit 1
fi

mkdir -p "${DIST_DIR}"

package_root="${DIST_DIR}/${PACKAGE_NAME}"
rm -rf "${package_root}"
mkdir -p \
	"${package_root}/config" \
	"${package_root}/deploy" \
	"${package_root}/deploy/templates" \
	"${package_root}/scripts" \
	"${package_root}/resources/iocs" \
	"${package_root}/sigma-rules"

install -m 0755 "${BINARY_PATH}" "${package_root}/aurora"
if [[ -n "${UTILITY_BINARY_PATH}" ]]; then
	install -m 0755 "${UTILITY_BINARY_PATH}" "${package_root}/aurora-util"
fi
install -m 0644 deploy/aurora.service "${package_root}/deploy/aurora.service"
install -m 0644 deploy/aurora.env "${package_root}/config/aurora.env"
install -m 0644 deploy/templates/aurora.env.example "${package_root}/config/aurora.env.example"
install -m 0644 deploy/templates/rsyslog-aurora.conf.example "${package_root}/deploy/templates/rsyslog-aurora.conf.example"
install -m 0644 deploy/templates/aurora-maintenance.cron.example "${package_root}/deploy/templates/aurora-maintenance.cron.example"
install -m 0755 scripts/install-service.sh "${package_root}/scripts/install-service.sh"
install -m 0755 scripts/install-maintenance-cron.sh "${package_root}/scripts/install-maintenance-cron.sh"
install -m 0644 resources/iocs/filename-iocs.txt "${package_root}/resources/iocs/filename-iocs.txt"
install -m 0644 resources/iocs/c2-iocs.txt "${package_root}/resources/iocs/c2-iocs.txt"
cp -a "${SIGMA_REPO_DIR}/rules/linux" "${package_root}/sigma-rules/"

# is_linux_rule succeeds for a Sigma rule file with "product: linux" in its
# logsource block that is not deprecated or unsupported. It reads the block
# layout the Sigma repository uses; the same rule set as
# "aurora-util update-signatures", which parses the YAML.
is_linux_rule() {
	awk '
		/^logsource:/ { in_ls = 1; next }
		/^[^ \t#-]/  { in_ls = 0 }
		in_ls && /^[ \t]+product:[ \t]*["'"'"']?[Ll]inux["'"'"']?[ \t]*(#.*)?$/ { found = 1 }
		/^status:[ \t]*["'"'"']?(deprecated|unsupported)/ { bad = 1 }
		END { exit !(found && !bad) }
	' "$1"
}

# Besides rules/linux, install every other rule in the Sigma repository that is
# tagged "product: linux" (for example in rules-emerging-threats). They go to
# sigma-rules/linux/linux-tagged and keep their path, as "aurora-util update-signatures"
# does.
other_linux_count=0
while IFS= read -r -d '' rel_path; do
	rel_path="${rel_path#./}"
	if is_linux_rule "${SIGMA_REPO_DIR}/${rel_path}"; then
		dest="${package_root}/sigma-rules/linux/linux-tagged/${rel_path}"
		mkdir -p "$(dirname "${dest}")"
		cp -p "${SIGMA_REPO_DIR}/${rel_path}" "${dest}"
		other_linux_count=$((other_linux_count + 1))
	fi
done < <(cd "${SIGMA_REPO_DIR}" && find . -type f -name '*.yml' \
	-path './rules*' \
	-not -path './rules/linux/*' \
	-not -path '*/deprecated/*' -not -path '*/unsupported/*' -print0)
echo "Included ${other_linux_count} Linux-tagged rules from outside rules/linux"
chmod 0755 "${package_root}/aurora"
if [[ -f "${package_root}/aurora-util" ]]; then
	chmod 0755 "${package_root}/aurora-util"
fi

sigma_sha="unknown"
if git -C "${SIGMA_REPO_DIR}" rev-parse HEAD >/dev/null 2>&1; then
	sigma_sha="$(git -C "${SIGMA_REPO_DIR}" rev-parse HEAD)"
fi

cat >"${package_root}/sigma-rules/SOURCE.txt" <<EOF
repo=https://github.com/SigmaHQ/sigma
commit=${sigma_sha}
included_path=rules/linux,all other rules with product linux
EOF

if [[ -f "LICENSE" ]]; then
	install -m 0644 LICENSE "${package_root}/LICENSE"
fi

cat >"${package_root}/README.md" <<'EOF'
# Aurora Linux Bundle

Run as root:

```bash
sudo ./aurora --rules ./sigma-rules/linux/ --json
```

Output is NDJSON (one JSON object per line). Example:

```bash
sudo ./aurora --rules ./sigma-rules/linux/ --json | jq -c .
```
EOF

(
	cd "${package_root}"
	if command -v sha256sum >/dev/null 2>&1; then
		find . -type f ! -name checksums.txt -print0 | sort -z | xargs -0 sha256sum > checksums.txt
	else
		find . -type f ! -name checksums.txt -print0 | sort -z | xargs -0 shasum -a 256 > checksums.txt
	fi
)

(
	cd "${DIST_DIR}"
	tar -czf "${ARCHIVE_NAME}" "${PACKAGE_NAME}"
)

archive_path="${DIST_DIR}/${ARCHIVE_NAME}"
mapfile -t archive_roots < <(tar -tzf "${archive_path}" | awk -F/ 'NF > 0 {print $1}' | sort -u)
if [[ "${#archive_roots[@]}" -ne 1 || "${archive_roots[0]}" != "${PACKAGE_NAME}" ]]; then
	echo "archive root validation failed: expected only ${PACKAGE_NAME}, got: ${archive_roots[*]}" >&2
	exit 1
fi

echo "wrote ${archive_path}"
echo "archive preview:"
tar -tzf "${archive_path}" | sed -n '1,10p'
