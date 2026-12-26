#!/usr/bin/env bash

demo_network_subnet() {
    case "$1" in
        eta-traffic) echo "172.20.0.0/22" ;;
        eta-victim-traffic) echo "172.21.0.0/22" ;;
        *) echo "Unapproved demo network: $1" >&2; return 1 ;;
    esac
}

demo_pilot_name() {
    local alias_name="$1" number="$2"
    [[ "$alias_name" == a || "$alias_name" == b ]] && [[ "$number" =~ ^[0-9]+$ ]] &&
        (( number >= 1 && number <= 50 )) || return 1
    printf 'eta-%s-%02d\n' "$alias_name" "$number"
}

demo_verify_local_docker() {
    local expected="$1" context endpoint daemon
    [[ -z "${DOCKER_HOST:-}" && -z "${DOCKER_CONTEXT:-}" ]] || {
        echo "Unset DOCKER_HOST and DOCKER_CONTEXT; remote Docker is not permitted." >&2; return 1;
    }
    [[ "$(uname -s)" == Linux && -n "$expected" && "$(hostname)" == "$expected" ]] || {
        echo "Expected Linux host name does not match this host." >&2; return 1;
    }
    context="$(command docker context show)" || return 1
    endpoint="$(command docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')" || return 1
    [[ "$endpoint" == unix:///var/run/docker.sock ]] || {
        echo "Docker context does not target the local socket." >&2; return 1;
    }
    daemon="$(command docker --host unix:///var/run/docker.sock info --format '{{.Name}}')" || return 1
    [[ "$daemon" == "$expected" ]] || {
        echo "Docker daemon name does not match the intended host." >&2; return 1;
    }
}

demo_container_id() {
    local name="$1" network="${2:-eta-traffic}" details id image command memory cpus pids restart networks attached mounts
    demo_network_subnet "$network" >/dev/null || return 1
    details="$(docker inspect --type container --format '{{.Id}}|{{.Config.Image}}|{{json .Config.Cmd}}|{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.PidsLimit}}|{{.HostConfig.RestartPolicy.Name}}|{{len .NetworkSettings.Networks}}|{{if index .NetworkSettings.Networks "'"$network"'"}}yes{{else}}no{{end}}|{{len .Mounts}}' "$name")" || return 1
    IFS='|' read -r id image command memory cpus pids restart networks attached mounts <<<"$details"
    if [[ -z "$id" || "$image" != "alpine:latest" ||
          "$command" != '["sh","-c","while :; do sleep 3600; done"]' ||
          "$memory" != 33554432 || "$cpus" != 100000000 || "$pids" != 16 ||
          "$restart" != "unless-stopped" || "$networks" != 1 || "$attached" != yes ||
          "$mounts" != 0 ]]; then
        echo "Refusing to modify $name: its configuration does not match the demo container." >&2
        return 1
    fi
    printf '%s\n' "$id"
}
