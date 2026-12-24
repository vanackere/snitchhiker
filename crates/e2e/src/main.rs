//! Snitchhiker's end-to-end scenarios. This program changes the firewall, loads BPF and runs the daemon: it refuses
//! to run anywhere but in the disposable test VMs of `e2e/` (`e2e/run.sh` copies it there and runs it as root).
//!
//! Usage: `snitchhiker-e2e [filter]`, running every scenario whose name contains `filter`.

use std::io::{self, Write as _};
use std::process::ExitCode;
use std::time::Instant;

mod agents;
mod attribution;
mod containers;
mod daemon;
mod escape;
mod late;
mod local_auth;
mod names;
mod nftables;
mod perf;
mod pointer;
mod prompts;
mod push;
mod queue;
mod remote;
mod seed;
mod stepup;
mod subscriptions;
mod tamper;
mod tray;
mod util;

/// A scenario: a name and a function that fails with a message.
type Scenario = (&'static str, fn() -> Result<(), String>);

const SCENARIOS: &[Scenario] = &[
    ("nftables/install", nftables::install),
    ("nftables/reinstall-is-atomic", nftables::reinstall_replaces),
    ("nftables/remove", nftables::remove),
    (
        "nftables/other-tables-untouched",
        nftables::other_tables_untouched,
    ),
    ("queue/holds-until-accepted", queue::holds_until_accepted),
    (
        "queue/dropped-never-connects",
        queue::dropped_never_connects,
    ),
    ("queue/unbound-fails-closed", queue::unbound_fails_closed),
    (
        "queue/unbound-with-bypass-fails-open",
        queue::unbound_with_bypass_fails_open,
    ),
    (
        "queue/goes-on-after-overflow",
        queue::goes_on_after_overflow,
    ),
    (
        "queue/bound-under-traffic-holds-nothing-unknown",
        queue::bound_under_traffic_holds_nothing_unknown,
    ),
    ("attribution/tcp-v4", attribution::tcp_v4),
    ("attribution/tcp-v6", attribution::tcp_v6),
    ("attribution/udp-sendto", attribution::udp_sendto),
    (
        "local-auth/setgid-client-accepted",
        local_auth::setgid_client_accepted,
    ),
    (
        "local-auth/plain-process-cannot-connect",
        local_auth::plain_process_cannot_connect,
    ),
    (
        "local-auth/open-socket-still-refuses-plain-process",
        local_auth::open_socket_still_refuses_plain_process,
    ),
    (
        "local-auth/unregistered-setgid-binary-refused",
        local_auth::unregistered_setgid_binary_refused,
    ),
    (
        "local-auth/traced-client-refused",
        local_auth::traced_client_refused,
    ),
    (
        "local-auth/same-user-cannot-attach-or-read-memory",
        local_auth::same_user_cannot_attach_or_read_memory,
    ),
    (
        "local-auth/daemon-client-socket",
        local_auth::daemon_client_socket,
    ),
    (
        "local-auth/registered-clients-are-pinned",
        local_auth::registered_clients_are_pinned,
    ),
    (
        "local-auth/connection-ends-with-its-process",
        local_auth::connection_ends_with_its_process,
    ),
    (
        "local-auth/client-refuses-a-fake-node",
        local_auth::client_refuses_a_fake_node,
    ),
    (
        "tamper/admin-socket-refuses-ordinary-users",
        tamper::admin_socket_refuses_ordinary_users,
    ),
    (
        "tamper/disguised-clients-are-refused",
        tamper::disguised_clients_are_refused,
    ),
    (
        "tamper/configuration-state-and-runtime-are-root-only",
        tamper::configuration_state_and_runtime_are_root_only,
    ),
    (
        "tamper/the-service-cannot-be-stopped-or-changed",
        tamper::the_service_cannot_be_stopped_or_changed,
    ),
    (
        "tamper/the-daemon-cannot-be-signalled-or-traced",
        tamper::the_daemon_cannot_be_signalled_or_traced,
    ),
    (
        "tamper/bpf-programs-and-maps-are-out-of-reach",
        tamper::bpf_programs_and_maps_are_out_of_reach,
    ),
    (
        "tamper/connecting-while-rules-reload",
        tamper::connecting_while_rules_reload,
    ),
    (
        "subscriptions/events-resume-from-a-sequence-number",
        subscriptions::events_resume_from_a_sequence_number,
    ),
    (
        "subscriptions/events-come-as-columnar-blocks",
        subscriptions::events_come_as_columnar_blocks,
    ),
    (
        "subscriptions/waiting-prompts-are-sent-on-subscribing",
        subscriptions::waiting_prompts_are_sent_on_subscribing,
    ),
    (
        "step-up/local-settings-need-no-authorization",
        stepup::local_settings_need_no_authorization,
    ),
    (
        "step-up/rule-changes-need-no-authorization",
        stepup::rule_changes_need_no_authorization,
    ),
    (
        "step-up/other-local-users-are-viewers",
        stepup::other_local_users_are_viewers,
    ),
    (
        "agents/a-proposal-is-approved-for-the-session",
        agents::a_proposal_is_approved_for_the_session,
    ),
    (
        "agents/a-broad-proposal-is-marked-and-approved",
        agents::a_broad_proposal_is_marked_and_approved,
    ),
    (
        "agents/envelopes-approve-and-muting-denies",
        agents::envelopes_approve_and_muting_denies,
    ),
    ("daemon/enforces-rules", daemon::enforces_rules),
    (
        "daemon/an-until-restart-rule-ends-with-the-daemon",
        daemon::an_until_restart_rule_ends_with_the_daemon,
    ),
    (
        "daemon/stopping-is-no-tampering",
        daemon::stopping_is_no_tampering,
    ),
    (
        "daemon/a-table-removed-during-the-start-is-put-back",
        daemon::a_table_removed_during_the_start_is_put_back,
    ),
    (
        "daemon/a-firewall-on-trial-doesnt-outlive-the-daemon",
        daemon::a_firewall_on_trial_doesnt_outlive_the_daemon,
    ),
    (
        "daemon/turning-the-system-firewall-off-is-no-tampering",
        daemon::turning_the_system_firewall_off_is_no_tampering,
    ),
    (
        "daemon/alerts-reach-the-webhook-signed",
        daemon::alerts_reach_the_webhook_signed,
    ),
    (
        "daemon/blocklists-block-what-is-on-them",
        daemon::blocklists_block_what_is_on_them,
    ),
    (
        "daemon/memory-stays-within-budget",
        daemon::memory_stays_within_budget,
    ),
    (
        "daemon/a-burst-of-connections-is-counted",
        daemon::a_burst_of_connections_is_counted,
    ),
    (
        "daemon/events-follow-and-stats",
        daemon::events_follow_and_stats,
    ),
    ("daemon/rules-on-packages", daemon::rules_on_packages),
    (
        "daemon/binaries-by-hash-and-writability",
        daemon::binaries_by_hash_and_writability,
    ),
    (
        "daemon/a-connection-from-before-the-daemon-is-attributed",
        daemon::a_connection_from_before_the_daemon_is_attributed,
    ),
    (
        "daemon/monitor-records-but-never-blocks",
        daemon::monitor_records_but_never_blocks,
    ),
    (
        "daemon/stopping-removes-the-table",
        daemon::stopping_removes_the_table,
    ),
    (
        "daemon/fail-closed-keeps-the-table",
        daemon::fail_closed_keeps_the_table,
    ),
    (
        "daemon/fail-closed-gives-up-on-a-crash-loop",
        daemon::fail_closed_gives_up_on_a_crash_loop,
    ),
    (
        "daemon/a-killed-daemon-lets-traffic-through",
        daemon::a_killed_daemon_lets_traffic_through,
    ),
    ("daemon/reject-fails-at-once", daemon::reject_fails_at_once),
    (
        "daemon/service-starts-ready-and-stops",
        daemon::service_starts_ready_and_stops,
    ),
    (
        "daemon/a-taken-queue-fails-the-start-with-nothing-in-place",
        daemon::a_taken_queue_fails_the_start_with_nothing_in_place,
    ),
    (
        "daemon/loopback-is-allowed-by-default",
        daemon::loopback_is_allowed_by_default,
    ),
    (
        "daemon/managed-rules-apply-and-are-locked",
        daemon::managed_rules_apply_and_are_locked,
    ),
    ("daemon/bytes-are-counted", daemon::bytes_are_counted),
    ("daemon/learn-then-enforce", daemon::learn_then_enforce),
    (
        "daemon/changes-are-recorded-and-undone",
        daemon::changes_are_recorded_and_undone,
    ),
    (
        "daemon/alerts-are-raised-and-acknowledged",
        daemon::alerts_are_raised_and_acknowledged,
    ),
    (
        "daemon/system-firewall-filters-inbound",
        daemon::system_firewall_filters_inbound,
    ),
    (
        "daemon/policy-changes-apply-at-once-and-undo",
        daemon::policy_changes_apply_at_once_and_undo,
    ),
    (
        "daemon/rules-are-edited-in-bulk-and-linted",
        daemon::rules_are_edited_in_bulk_and_linted,
    ),
    (
        "daemon/connections-are-listed-and-killed",
        daemon::connections_are_listed_and_killed,
    ),
    (
        "daemon/opensnitch-rules-import-and-apply",
        daemon::opensnitch_rules_import_and_apply,
    ),
    (
        "perf/foreign-sets-dont-slow-us-down",
        perf::foreign_sets_dont_slow_us_down,
    ),
    (
        "prompts/an-answer-decides-and-leaves-a-rule",
        prompts::an_answer_decides_and_leaves_a_rule,
    ),
    (
        "prompts/unanswered-prompts-time-out",
        prompts::unanswered_prompts_time_out,
    ),
    (
        "prompts/the-same-connections-share-a-prompt",
        prompts::the_same_connections_share_a_prompt,
    ),
    (
        "prompts/without-listeners-no-client-decides",
        prompts::without_listeners_no_client_decides,
    ),
    (
        "prompts/versions-of-a-program-share-a-prompt",
        prompts::versions_of_a_program_share_a_prompt,
    ),
    (
        "prompts/a-rule-settles-the-prompts-it-decides",
        prompts::a_rule_settles_the_prompts_it_decides,
    ),
    (
        "prompts/a-prompt-is-given-more-time",
        prompts::a_prompt_is_given_more_time,
    ),
    ("escape/tcp-fast-open", escape::tcp_fast_open),
    ("escape/udp-sendto", escape::udp_sendto),
    ("escape/ipv6-and-mapped-ipv4", escape::ipv6_and_mapped_ipv4),
    ("escape/icmp-ping-socket", escape::icmp_ping_socket),
    (
        "escape/the-kernels-own-packets-pass",
        escape::the_kernels_own_packets_pass,
    ),
    (
        "escape/raw-sockets-need-privileges",
        escape::raw_sockets_need_privileges,
    ),
    ("escape/spoofed-process-name", escape::spoofed_process_name),
    (
        "escape/non-dumpable-process-is-not-root",
        escape::non_dumpable_process_is_not_root,
    ),
    (
        "escape/allowed-path-in-a-private-mount-namespace",
        escape::allowed_path_in_a_private_mount_namespace,
    ),
    (
        "escape/sandboxed-service-is-the-host",
        escape::sandboxed_service_is_the_host,
    ),
    (
        "names/host-rules-match-resolved-names",
        names::host_rules_match_resolved_names,
    ),
    (
        "names/unsolicited-answers-teach-nothing",
        names::unsolicited_answers_teach_nothing,
    ),
    (
        "names/names-from-systemd-resolved",
        names::names_from_systemd_resolved,
    ),
    (
        "names/names-from-getaddrinfo",
        names::names_from_getaddrinfo,
    ),
    (
        "names/tls-connections-are-named-by-their-server-name",
        late::tls_connections_are_named_by_their_server_name,
    ),
    (
        "names/http-connections-are-named-by-their-host",
        late::http_connections_are_named_by_their_host,
    ),
    (
        "names/quic-connections-are-named-by-their-initial-packets",
        late::quic_connections_are_named_by_their_initial_packets,
    ),
    (
        "names/tls-connections-are-asked-about-by-their-server-name",
        late::tls_connections_are_asked_about_by_their_server_name,
    ),
    (
        "containers/a-bridged-containers-traffic-is-decided-by-its-program",
        containers::a_bridged_containers_traffic_is_decided_by_its_program,
    ),
    (
        "containers/rules-name-containers-by-name-image-and-compose-service",
        containers::rules_name_containers_by_name_image_and_compose_service,
    ),
    (
        "containers/a-containers-prompt-names-it-and-its-answer-holds-for-its-service",
        containers::a_containers_prompt_names_it_and_its_answer_holds_for_its_service,
    ),
    (
        "containers/a-rootful-podman-container-is-decided-by-its-program",
        containers::a_rootful_podman_container_is_decided_by_its_program,
    ),
    (
        "containers/a-rootless-podman-container-is-decided-inside-its-namespace",
        containers::a_rootless_podman_container_is_decided_inside_its_namespace,
    ),
    (
        "containers/a-named-namespaces-traffic-is-decided-inside-it",
        containers::a_named_namespaces_traffic_is_decided_inside_it,
    ),
    (
        "containers/a-name-for-the-hosts-namespace-leaves-its-table",
        containers::a_name_for_the_hosts_namespace_leaves_its_table,
    ),
    (
        "containers/a-namespace-that-loses-one-of-two-names-stays-decided",
        containers::a_namespace_that_loses_one_of_two_names_stays_decided,
    ),
    (
        "containers/the-packaged-service-sees-the-first-named-namespace",
        containers::the_packaged_service_sees_the_first_named_namespace,
    ),
    (
        "containers/a-vm-on-a-bridge-is-decided-by-its-name",
        containers::a_vm_on_a_bridge_is_decided_by_its_name,
    ),
    (
        "containers/removed-containers-take-their-id-rules-and-net-admin-is-flagged",
        containers::removed_containers_take_their_id_rules_and_net_admin_is_flagged,
    ),
    (
        "containers/docker-on-its-nftables-backend-is-decided-too",
        containers::docker_on_its_nftables_backend_is_decided_too,
    ),
    (
        "containers/a-libvirt-vm-is-decided-by-its-name",
        containers::a_libvirt_vm_is_decided_by_its_name,
    ),
    (
        "remote/a-paired-device-connects-and-is-unpaired",
        remote::a_paired_device_connects_and_is_unpaired,
    ),
    (
        "remote/a-device-pairs-by-code-on-the-lan",
        remote::a_device_pairs_by_code_on_the_lan,
    ),
    (
        "remote/another-major-version-is-refused",
        remote::another_major_version_is_refused,
    ),
    (
        "remote/a-device-connects-through-the-relay",
        remote::a_device_connects_through_the_relay,
    ),
    (
        "remote/a-device-behind-nat-reaches-a-firewalled-node",
        remote::a_device_behind_nat_reaches_a_firewalled_node,
    ),
    (
        "remote/a-devices-dangerous-request-waits-for-approval",
        remote::a_devices_dangerous_request_waits_for_approval,
    ),
    (
        "remote/prompts-escalate-to-devices-and-not-to-muted-ones",
        remote::prompts_escalate_to_devices_and_not_to_muted_ones,
    ),
    (
        "remote/devices-are-woken-and-told-when-the-node-goes",
        push::devices_are_woken_and_told_when_the_node_goes,
    ),
    (
        "remote/the-node-key-is-sealed-and-keeps-its-id",
        remote::the_node_key_is_sealed_and_keeps_its_id,
    ),
    (
        "remote/only-the-remote-service-is-served",
        remote::only_the_remote_service_is_served,
    ),
    (
        "remote/the-remote-services-traffic-is-the-nodes-own",
        remote::the_remote_services_traffic_is_the_nodes_own,
    ),
];

/// The marker `e2e/vm.sh` leaves in every test VM.
const VM_MARKER: &str = "/var/lib/snitchhiker-e2e-ready";

/// What a helper's outcome exits with.
fn exit(name: &str, outcome: Result<(), String>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{name}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The helpers the desktop scripts use in a session (`--seed`, `--drag`, `--tray`, `--click`, `--agent`).
fn helper(args: &[String]) -> Option<ExitCode> {
    let flag = args.get(1).map(String::as_str)?;
    let number = |i: usize| args.get(i).and_then(|a| a.parse::<u32>().ok());
    match flag {
        "--seed" => {
            let (path, count, days) = (
                args.get(2)?,
                args.get(3)?.parse().ok()?,
                args.get(4)?.parse().ok()?,
            );
            Some(exit("seed", seed::seed(path, count, days)))
        }
        "--drag" => {
            let (x1, y1, x2, y2) = (number(2)?, number(3)?, number(4)?, number(5)?);
            Some(exit("drag", pointer::drag(x1, y1, x2, y2)))
        }
        "--tray" => Some(exit("tray", tray::serve(args.get(2)?))),
        "--agent" => Some(exit("agent", agents::agent(args.get(2)?, args.get(3)?))),
        "--scroll" => {
            let (x, y, steps, interval) = (number(2)?, number(3)?, number(4)?, number(5)?);
            Some(exit(
                "scroll",
                pointer::scroll(x, y, steps, u64::from(interval)),
            ))
        }
        "--click" => {
            let right = args.get(4).is_some_and(|b| b == "right");
            Some(exit("click", pointer::click(number(2)?, number(3)?, right)))
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if let (Some("--protocol-client"), Some(socket)) =
        (args.get(1).map(String::as_str), args.get(2))
    {
        return local_auth::protocol_client(socket);
    }
    if let (Some("--add-rule"), Some(socket), Some(kind)) =
        (args.get(1).map(String::as_str), args.get(2), args.get(3))
    {
        return stepup::add_rule(socket, kind);
    }
    if let (Some("--set-policy"), Some(socket), Some(kind)) =
        (args.get(1).map(String::as_str), args.get(2), args.get(3))
    {
        return stepup::set_policy(socket, kind);
    }
    if let (Some("--request"), Some(socket), Some(step)) =
        (args.get(1).map(String::as_str), args.get(2), args.get(3))
    {
        return stepup::request(socket, step, args.get(4).map(String::as_str));
    }
    if let (Some("--remote-device"), Some(link)) = (args.get(1).map(String::as_str), args.get(2)) {
        return remote::device(link);
    }
    if let (Some("--approve"), Some(socket), Some(id)) =
        (args.get(1).map(String::as_str), args.get(2), args.get(3))
    {
        return stepup::approve(socket, id);
    }
    if let Some(code) = helper(&args) {
        return code;
    }
    if let (Some("--hand-off"), Some(socket)) = (args.get(1).map(String::as_str), args.get(2)) {
        return local_auth::hand_off(socket);
    }
    if let (Some("--client"), Some(socket)) = (args.get(1).map(String::as_str), args.get(2)) {
        return local_auth::client(socket, args.get(3).is_some_and(|a| a == "--hold"));
    }
    let mut out = io::stdout().lock();
    if !std::path::Path::new(VM_MARKER).exists() {
        let _ = writeln!(
            out,
            "refusing to run: this is not a test VM ({VM_MARKER} is missing)"
        );
        return ExitCode::FAILURE;
    }
    let filter = std::env::args().nth(1).unwrap_or_default();
    let mut failed = 0_u32;
    let mut ran = 0_u32;
    for (name, scenario) in SCENARIOS.iter().filter(|(name, _)| name.contains(&filter)) {
        ran += 1;
        let start = Instant::now();
        let result = scenario();
        let took = start.elapsed().as_millis();
        match result {
            Ok(()) => {
                let _ = writeln!(out, "ok    {name} ({took} ms)");
            }
            Err(message) => {
                failed += 1;
                let _ = writeln!(
                    out,
                    "FAIL  {name} ({took} ms)\n      {}",
                    message.replace('\n', "\n      ")
                );
            }
        }
    }
    let _ = writeln!(out, "\n{ran} scenarios, {failed} failed");
    if failed == 0 && ran > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
