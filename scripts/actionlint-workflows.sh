#!/usr/bin/env bash
# Run actionlint on every workflow, including GitHub self-repository references.
#
# actionlint 1.7.12 does not recognize the official $/... syntax. Valid references
# are rewritten only in a stream passed to actionlint, as equivalent ./... paths,
# so actionlint still checks the referenced action metadata and inputs. Workflow
# files on disk are not modified.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ACTIONLINT="${ACTIONLINT:-actionlint}"
ALLOWED='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-'

# Parse a workflow line. On a `$/` uses-reference, sets PARSED_* and returns 0.
# Returns 1 when the line is not a self-repository uses-reference.
parse_uses() {
  local content="$1"
  local text rest quote value suffix end ch trimmed
  local prefix_len

  PARSED_PREFIX=""
  PARSED_QUOTE=""
  PARSED_VALUE=""
  PARSED_SUFFIX=""

  text="${content#"${content%%[![:space:]]*}"}"
  prefix_len=$((${#content} - ${#text}))
  if [[ "$text" == "- "* ]]; then
    rest="${text:1}"
    rest="${rest#"${rest%%[![:space:]]*}"}"
    prefix_len=$((prefix_len + ${#text} - ${#rest}))
    text="$rest"
  fi
  [[ "$text" == uses:* ]] || return 1

  rest="${text#uses:}"
  local stripped="${rest#"${rest%%[![:space:]]*}"}"
  prefix_len=$((prefix_len + 5 + ${#rest} - ${#stripped}))
  rest="$stripped"

  quote=""
  if [[ "$rest" == \'* || "$rest" == \"* ]]; then
    quote="${rest:0:1}"
    rest="${rest:1}"
  fi
  [[ "$rest" == \$/* ]] || return 1

  end=0
  while [ "$end" -lt "${#rest}" ]; do
    ch="${rest:$end:1}"
    if [[ "$ch" =~ [[:space:]] ]] || { [ -n "$quote" ] && [ "$ch" = "$quote" ]; }; then
      break
    fi
    end=$((end + 1))
  done
  value="${rest:0:$end}"
  suffix="${rest:$end}"
  if [ -n "$quote" ]; then
    if [[ "$suffix" != "$quote"* ]]; then
      PARSED_PREFIX="${content:0:$prefix_len}"
      PARSED_VALUE='$/invalid value'
      return 0
    fi
    suffix="${suffix:1}"
  fi
  trimmed="${suffix#"${suffix%%[![:space:]]*}"}"
  if [ -n "$trimmed" ] && [[ "$trimmed" != \#* ]]; then
    PARSED_PREFIX="${content:0:$prefix_len}"
    PARSED_VALUE='$/invalid value'
    return 0
  fi

  PARSED_PREFIX="${content:0:$prefix_len}"
  PARSED_QUOTE="$quote"
  PARSED_VALUE="$value"
  PARSED_SUFFIX="$suffix"
  return 0
}

valid_reference_parts() {
  local relative="$1"
  local part i c
  local -a parts
  IFS='/' read -r -a parts <<< "$relative"
  [ "${#parts[@]}" -gt 0 ] || return 1
  for part in "${parts[@]}"; do
    if [ -z "$part" ] || [ "$part" = "." ] || [ "$part" = ".." ]; then
      return 1
    fi
    for ((i = 0; i < ${#part}; i++)); do
      c="${part:$i:1}"
      [[ "$ALLOWED" == *"$c"* ]] || return 1
    done
  done
  return 0
}

normalize_workflow() {
  local relative_path="$1"
  local file="$2"
  local line content ending output="" changed=1 number=0
  local relative target resolved root_resolved is_action is_workflow
  local -a parts
  local part

  root_resolved="$(realpath "$ROOT")"
  while IFS= read -r line || [ -n "$line" ]; do
    number=$((number + 1))
    if [[ "$line" == *$'\r' ]]; then
      content="${line%$'\r'}"
      ending=$'\r\n'
    else
      content="$line"
      ending=$'\n'
    fi
    if parse_uses "$content"; then
      relative="${PARSED_VALUE:2}"
      if ! valid_reference_parts "$relative"; then
        echo "$relative_path:$number: invalid self-repository reference: $PARSED_VALUE" >&2
        return 1
      fi
      IFS='/' read -r -a parts <<< "$relative"
      target="$ROOT"
      for part in "${parts[@]}"; do
        target="$target/$part"
      done
      if [ -e "$target" ]; then
        resolved="$(realpath "$target")"
      else
        resolved="$(realpath -m "$target")"
      fi
      case "$resolved" in
        "$root_resolved" | "$root_resolved"/*) ;;
        *)
          echo "$relative_path:$number: self-repository reference leaves the repository: $PARSED_VALUE" >&2
          return 1
          ;;
      esac
      is_action=0
      if [ -f "$target/action.yml" ] || [ -f "$target/action.yaml" ]; then
        is_action=1
      fi
      is_workflow=0
      if [ "${#parts[@]}" -eq 3 ] && [ "${parts[0]}" = ".github" ] && [ "${parts[1]}" = "workflows" ]; then
        case "$target" in
          *.yml | *.yaml)
            [ -f "$target" ] && is_workflow=1
            ;;
        esac
      fi
      if [ "$is_action" -eq 0 ] && [ "$is_workflow" -eq 0 ]; then
        echo "$relative_path:$number: self-repository reference does not exist: $PARSED_VALUE" >&2
        return 1
      fi
      output+="${PARSED_PREFIX}${PARSED_QUOTE}./${relative}${PARSED_QUOTE}${PARSED_SUFFIX}${ending}"
      changed=0
    else
      output+="${content}${ending}"
    fi
  done < "$file"

  # `read` yields a final unterminated line; drop the newline added above when
  # the original file did not end with one.
  if [ -n "$output" ] && [ -n "$(tail -c 1 "$file" || true)" ]; then
    output="${output%$'\n'}"
    output="${output%$'\r'}"
  fi

  NORMALIZED="$output"
  NORMALIZED_CHANGED="$changed"
}

mapfile -t workflows < <(
  find "$ROOT/.github/workflows" -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) ! -name '.*' |
    LC_ALL=C sort
)
if [ "${#workflows[@]}" -eq 0 ]; then
  echo "No workflows found" >&2
  exit 1
fi

direct=()
translated_paths=()
translated_texts=()
for path in "${workflows[@]}"; do
  relative="${path#"$ROOT"/}"
  normalize_workflow "$relative" "$path"
  if [ "$NORMALIZED_CHANGED" -eq 0 ]; then
    translated_paths+=("$relative")
    translated_texts+=("$NORMALIZED")
  else
    direct+=("$relative")
  fi
done

status=0
if [ "${#direct[@]}" -gt 0 ]; then
  "$ACTIONLINT" -- "${direct[@]}" || status=$?
fi
for i in "${!translated_paths[@]}"; do
  printf '%s' "${translated_texts[$i]}" |
    "$ACTIONLINT" -config-file .github/actionlint.yaml -stdin-filename "${translated_paths[$i]}" - ||
    status=$?
done
if [ "$status" -ne 0 ]; then
  exit 1
fi
exit 0
