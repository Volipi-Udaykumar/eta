cat > /tmp/eta_compare.sh <<'EOF'
#!/bin/bash
# Usage: bash eta_compare.sh BEFORE_COMMIT AFTER_COMMIT
set -u
repo=$(git rev-parse --show-toplevel) || exit 1
work=$(mktemp -d /tmp/eta-compare.XXXXXX) || exit 1
run() {
    git -C "$repo" worktree add --detach "$work/$1" "$2" >/dev/null 2>&1 || { echo "Cannot open commit $2"; exit 1; }
    ln -s "$repo/.venv" "$work/$1/.venv"
    mkdir "$work/home-$1"
    echo "Running $1 ($2), started $(date +%H:%M)"
    (cd "$work/$1" && env -i HOME="$work/home-$1" PATH="$PATH" LANG=en_US.UTF-8 PYTHONDONTWRITEBYTECODE=1 \
        .venv/bin/python -m pytest ${TESTS:-tests} -q -rfE -p no:cacheprovider) >"$work/$1.log" 2>&1
    tail -1 "$work/$1.log"
    grep -E '^(FAILED|ERROR) ' "$work/$1.log" | sed 's/ - .*//' | sort -u >"$work/$1.txt"
    git -C "$repo" worktree remove --force "$work/$1"
    tail -1 "$work/$1.log" | grep -q ' passed' || { echo "The $1 run did not finish. See $work/$1.log"; exit 1; }
}
run before "$1"
run after "$2"
echo "NEW FAILURES: $(comm -13 "$work/before.txt" "$work/after.txt" | wc -l | tr -d ' ')"
comm -13 "$work/before.txt" "$work/after.txt"
echo "Logs: $work"
EOF
caffeinate -i bash /tmp/eta_compare.sh be6d3f3 3a4779c
