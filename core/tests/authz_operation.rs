//! Operations: rules about commands, who approves, who stops every AI, and
//! what a session's AI may do on its own machine.

mod common;

use common::*;
use pilottree_core::authz::{
    Actor, AiPolicy, Effect, HaltAction, OperationFacts, Refusal, Request, SessionFacts,
};
use proptest::prelude::*;

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|&word| word.to_owned()).collect()
}

/// root(0) ─ 1 (a machine, AI policy: approval) ─ 2 (a service on it)
///         └ 3 (another machine, AI policy: full)
///
/// - account 1 owns the project, and approves;
/// - account 2 operates: `exec` everywhere, and approves;
/// - account 3 may `exec` on machine 1 only once someone approves;
/// - account 4 sees the tree and nothing more.
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    world.policy(0, AiPolicy::Off);
    world.policy(1, AiPolicy::Approval);
    world.policy(3, AiPolicy::Full);
    for capability in [VIEW, GRANT_MANAGE, APPROVAL_DECIDE] {
        world.grant(user(1), 0, capability, Effect::Allow);
    }
    for member in [2, 3, 4] {
        world.grant(user(member), 0, VIEW, Effect::Allow);
    }
    world.grant(user(2), 0, EXEC, Effect::Allow);
    world.grant(user(2), 0, APPROVAL_DECIDE, Effect::Allow);
    world.grant(user(3), 1, EXEC, Effect::Approval);
    world
}

fn decide(world: &World, actor: Actor, node_number: u128, command: &[&str]) -> Effect {
    let request = Request {
        actor,
        node: node(node_number),
        capability: EXEC,
        now: now(),
    };
    world
        .snapshot()
        .decide_operation(&request, Some(&argv(command)))
        .unwrap()
        .effect
}

#[test]
fn without_a_rule_the_grants_and_the_policy_stand() {
    let world = world();
    assert_eq!(decide(&world, human(2), 1, &["uptime"]), Effect::Allow);
    assert_eq!(decide(&world, human(3), 1, &["uptime"]), Effect::Approval);
    assert_eq!(decide(&world, human(4), 1, &["uptime"]), Effect::Deny);
    // The AI of someone allowed outright: as the node's policy says.
    assert_eq!(decide(&world, ai(2), 1, &["uptime"]), Effect::Approval);
    assert_eq!(decide(&world, ai(2), 2, &["uptime"]), Effect::Approval);
    assert_eq!(decide(&world, ai(2), 3, &["uptime"]), Effect::Allow);
    assert_eq!(decide(&world, ai(2), 0, &["uptime"]), Effect::Deny);
}

#[test]
fn an_allow_rule_excuses_an_ai_from_asking_and_does_nothing_else() {
    let mut world = world();
    let rule = world.rule(1, "docker logs **", Effect::Allow);
    // The AI of someone allowed outright no longer asks — for that command.
    assert_eq!(
        decide(&world, ai(2), 1, &["docker", "logs", "web"]),
        Effect::Allow
    );
    assert_eq!(
        decide(&world, ai(2), 2, &["docker", "logs", "web"]),
        Effect::Allow
    );
    assert_eq!(
        decide(&world, ai(2), 1, &["docker", "rm", "web"]),
        Effect::Approval
    );
    // The rule is named in the answer.
    let request = Request {
        actor: ai(2),
        node: node(2),
        capability: EXEC,
        now: now(),
    };
    let decision = world
        .snapshot()
        .decide_operation(&request, Some(&argv(&["docker", "logs", "web"])))
        .unwrap();
    let matched = decision.rule.unwrap();
    assert_eq!((matched.rule, matched.node), (rule, node(1)));
    assert_eq!(decision.base.effect, Effect::Approval);

    // A person who must ask still asks: the rule is about the AI policy.
    assert_eq!(
        decide(&world, human(3), 1, &["docker", "logs", "web"]),
        Effect::Approval
    );
    // So does their AI: it never does more than its owner.
    assert_eq!(
        decide(&world, ai(3), 1, &["docker", "logs", "web"]),
        Effect::Approval
    );
    // Someone not allowed is not allowed, and neither is their AI.
    assert_eq!(
        decide(&world, human(4), 1, &["docker", "logs", "web"]),
        Effect::Deny
    );
    assert_eq!(
        decide(&world, ai(4), 1, &["docker", "logs", "web"]),
        Effect::Deny
    );
    // Where the policy is off, or read only, there is nothing to excuse.
    world.rule(0, "docker logs **", Effect::Allow);
    assert_eq!(
        decide(&world, ai(2), 0, &["docker", "logs", "web"]),
        Effect::Deny
    );
    world.policy(1, AiPolicy::Read);
    assert_eq!(
        decide(&world, ai(2), 1, &["docker", "logs", "web"]),
        Effect::Deny
    );
}

#[test]
fn an_allow_rule_does_not_undo_a_limit_on_the_ai_itself() {
    let mut world = world();
    world.rule(1, "docker logs **", Effect::Allow);
    // Its owner said: my AI asks, on this machine.
    world.grant(ai_of(2), 1, EXEC, Effect::Approval);
    assert_eq!(
        decide(&world, ai(2), 1, &["docker", "logs", "web"]),
        Effect::Approval
    );
}

#[test]
fn an_excuse_is_for_the_program_named_and_no_other() {
    let mut world = world();
    world.rule(1, "docker logs **", Effect::Allow);
    for command in [
        &["./docker", "logs", "web"][..],
        &["/tmp/docker", "logs", "web"],
        &["sh", "-c", "docker logs web"],
        &["docker"],
    ] {
        assert_eq!(
            decide(&world, ai(2), 1, command),
            Effect::Approval,
            "{command:?}"
        );
    }
}

#[test]
fn a_deny_rule_stops_everyone_and_an_approval_rule_makes_everyone_ask() {
    let mut world = world();
    world.rule(0, "rm **", Effect::Deny);
    world.rule(1, "systemctl restart *", Effect::Approval);
    for actor in [human(1), human(2), human(3), ai(2)] {
        for node_number in [1, 2, 3] {
            for command in [&["rm", "-rf", "/"][..], &["/bin/rm", "x"]] {
                assert_eq!(decide(&world, actor, node_number, command), Effect::Deny);
            }
        }
    }
    // Allowed outright, and still asks for this one — on that machine.
    assert_eq!(
        decide(&world, human(2), 1, &["systemctl", "restart", "nginx"]),
        Effect::Approval
    );
    assert_eq!(
        decide(&world, human(2), 3, &["systemctl", "restart", "nginx"]),
        Effect::Allow
    );
    // An AI where the policy is full asks too.
    world.rule(3, "systemctl restart *", Effect::Approval);
    assert_eq!(
        decide(&world, ai(2), 3, &["systemctl", "restart", "nginx"]),
        Effect::Approval
    );
    // A rule never turns a denial into asking.
    assert_eq!(
        decide(&world, human(4), 1, &["systemctl", "restart", "nginx"]),
        Effect::Deny
    );
}

#[test]
fn the_nearest_node_with_a_matching_rule_decides_and_there_the_strictest() {
    let mut world = world();
    world.rule(0, "docker **", Effect::Deny);
    world.rule(1, "docker logs **", Effect::Allow);
    // The nearer rule is the one about this command: the root's is not reached.
    assert_eq!(
        decide(&world, ai(2), 2, &["docker", "logs", "web"]),
        Effect::Allow
    );
    // A command the nearer node has no rule about falls to the one above.
    assert_eq!(
        decide(&world, ai(2), 2, &["docker", "rm", "web"]),
        Effect::Deny
    );
    assert_eq!(decide(&world, human(2), 3, &["docker", "ps"]), Effect::Deny);
    // Two on one node: the strictest.
    world.rule(1, "docker logs --follow **", Effect::Approval);
    assert_eq!(
        decide(&world, ai(2), 2, &["docker", "logs", "--follow", "web"]),
        Effect::Approval
    );
    world.rule(1, "docker logs **", Effect::Deny);
    assert_eq!(
        decide(&world, ai(2), 2, &["docker", "logs", "web"]),
        Effect::Deny
    );
}

#[test]
fn rules_are_about_commands_only() {
    let mut world = world();
    world.rule(0, "rm **", Effect::Deny);
    let request = Request {
        actor: human(2),
        node: node(1),
        capability: EXEC,
        now: now(),
    };
    // Not a command (reading a file, say): no rule is looked at.
    let decision = world.snapshot().decide_operation(&request, None).unwrap();
    assert_eq!(decision.effect, Effect::Allow);
    assert!(decision.rule.is_none());
}

#[test]
fn an_emergency_stop_is_not_excused() {
    let mut world = world();
    world.rule(1, "docker logs **", Effect::Allow);
    world.halt(1);
    assert_eq!(
        decide(&world, ai(2), 2, &["docker", "logs", "web"]),
        Effect::Deny
    );
    // People go on.
    assert_eq!(
        decide(&world, human(2), 2, &["docker", "logs", "web"]),
        Effect::Allow
    );
}

// ───────────────────────── approving ─────────────────────────

fn approve(
    world: &World,
    approver: Actor,
    requester: Actor,
    node_number: u128,
) -> Result<(), Refusal> {
    let command = argv(&["systemctl", "restart", "nginx"]);
    let facts = OperationFacts {
        requester,
        node: node(node_number),
        capability: EXEC,
        command: Some(&command),
    };
    world.snapshot().check_approval(approver, &facts, now())
}

#[test]
fn someone_allowed_to_decide_approves_anothers_request() {
    let world = world();
    assert_eq!(approve(&world, human(1), human(3), 1), Ok(()));
    assert_eq!(approve(&world, human(2), human(3), 1), Ok(()));
    assert_eq!(approve(&world, human(1), ai(2), 1), Ok(()));
    assert_eq!(approve(&world, human(1), ai(3), 1), Ok(()));
}

#[test]
fn it_takes_the_capability_on_the_node_and_a_person() {
    let mut world = world();
    assert_eq!(
        approve(&world, human(4), human(3), 1),
        Err(Refusal::NotAllowed {
            capability: APPROVAL_DECIDE,
            node: node(1)
        })
    );
    // Allowed to decide elsewhere is not allowed here.
    world.grant(user(4), 3, APPROVAL_DECIDE, Effect::Allow);
    assert!(approve(&world, human(4), human(3), 1).is_err());
    // An AI approves nothing, whoever owns it.
    assert_eq!(approve(&world, ai(1), human(3), 1), Err(Refusal::NotHuman));
}

#[test]
fn nobody_approves_their_own_request() {
    let mut world = world();
    world.grant(user(3), 1, APPROVAL_DECIDE, Effect::Allow);
    assert_eq!(
        approve(&world, human(3), human(3), 1),
        Err(Refusal::OwnRequest)
    );
    // Someone else still can.
    assert_eq!(approve(&world, human(2), human(3), 1), Ok(()));
}

#[test]
fn an_owner_approves_their_own_ai_only_where_they_need_not_ask_themselves() {
    let mut world = world();
    // Account 2 is allowed outright: the asking is the machine's AI policy.
    assert_eq!(approve(&world, human(2), ai(2), 1), Ok(()));
    // Account 3 must ask for themselves, so cannot say yes to their AI.
    world.grant(user(3), 1, APPROVAL_DECIDE, Effect::Allow);
    assert_eq!(
        approve(&world, human(3), ai(3), 1),
        Err(Refusal::OwnRequest)
    );
    assert_eq!(approve(&world, human(2), ai(3), 1), Ok(()));
    // Nor where a rule makes everyone ask for this command.
    world.rule(1, "systemctl restart *", Effect::Approval);
    assert_eq!(
        approve(&world, human(2), ai(2), 1),
        Err(Refusal::OwnRequest)
    );
    assert_eq!(approve(&world, human(1), ai(2), 1), Ok(()));
}

#[test]
fn what_is_no_longer_allowed_cannot_be_approved() {
    let mut world = world();
    assert_eq!(approve(&world, human(1), ai(2), 1), Ok(()));
    // An emergency stop since it was asked.
    world.halt(0);
    assert_eq!(
        approve(&world, human(1), ai(2), 1),
        Err(Refusal::RequestNoLongerAllowed)
    );
    // People's requests are not stopped by it.
    assert_eq!(approve(&world, human(1), human(3), 1), Ok(()));
    // A rule that now denies the command.
    world.rule(1, "systemctl **", Effect::Deny);
    assert_eq!(
        approve(&world, human(1), human(3), 1),
        Err(Refusal::RequestNoLongerAllowed)
    );
    // Someone who was never allowed.
    assert_eq!(
        approve(&world, human(1), human(4), 3),
        Err(Refusal::RequestNoLongerAllowed)
    );
}

// ───────────────────────── the emergency stop ─────────────────────────

#[test]
fn anyone_who_sees_a_node_stops_every_ai_on_it_and_its_manager_lets_them_go() {
    let mut world = world();
    let check = |world: &World, actor, node_number, action| {
        world
            .snapshot()
            .check_halt(actor, node(node_number), action, now())
    };
    for person in [1, 2, 3, 4] {
        assert_eq!(check(&world, human(person), 1, HaltAction::Set), Ok(()));
    }
    // Lifting is for whoever manages the node.
    assert_eq!(check(&world, human(1), 1, HaltAction::Lift), Ok(()));
    for person in [2, 3, 4] {
        assert_eq!(
            check(&world, human(person), 1, HaltAction::Lift),
            Err(Refusal::NoGrantManage(node(1)))
        );
    }
    world.grant(user(2), 1, GRANT_MANAGE, Effect::Allow);
    assert_eq!(check(&world, human(2), 2, HaltAction::Lift), Ok(()));
    assert!(check(&world, human(2), 3, HaltAction::Lift).is_err());
    // An AI neither stops nor lifts.
    for action in [HaltAction::Set, HaltAction::Lift] {
        assert_eq!(check(&world, ai(1), 1, action), Err(Refusal::NotHuman));
    }
    // Someone who cannot see the node cannot stop anything on it.
    let mut hidden = World::tree(&[(1, 0)]);
    hidden.grant(user(1), 0, VIEW, Effect::Allow);
    hidden.grant(user(1), 0, GRANT_MANAGE, Effect::Allow);
    assert_eq!(
        check(&hidden, human(2), 1, HaltAction::Set),
        Err(Refusal::NotAllowed {
            capability: VIEW,
            node: node(1)
        })
    );
}

#[test]
fn the_rules_about_commands_are_set_by_whoever_sets_the_ai_policy() {
    let mut world = world();
    let check = |world: &World, actor, node_number| {
        world
            .snapshot()
            .check_command_rule_change(actor, node(node_number), now())
    };
    assert_eq!(check(&world, human(1), 2), Ok(()));
    assert_eq!(
        check(&world, human(2), 2),
        Err(Refusal::NoGrantManage(node(2)))
    );
    assert_eq!(check(&world, ai(1), 2), Err(Refusal::NotHuman));
    world.grant(user(2), 1, GRANT_MANAGE, Effect::Allow);
    assert_eq!(check(&world, human(2), 2), Ok(()));
    assert!(check(&world, human(2), 3).is_err());
}

#[test]
fn when_deployments_happen_and_what_runs_by_itself_are_said_by_whoever_sets_the_ai_policy() {
    // A period in which nothing is deployed holds for everyone; a task
    // that runs by itself is an AI with nobody at its terminal. Both are
    // the say of whoever says what an AI may do on the node — never of an
    // AI, and never of someone who only works there.
    let mut world = world();
    use pilottree_core::authz::{NodeId, Snapshot};
    type Check = fn(&Snapshot, Actor, NodeId, time::OffsetDateTime) -> Result<(), Refusal>;
    let rules: [(&str, Check); 2] = [
        ("deploy windows", |snapshot, actor, node, now| {
            snapshot.check_deploy_window_change(actor, node, now)
        }),
        ("automations", |snapshot, actor, node, now| {
            snapshot.check_automation_change(actor, node, now)
        }),
    ];
    for (name, check) in rules {
        let snapshot = world.snapshot();
        assert_eq!(check(&snapshot, human(1), node(2), now()), Ok(()), "{name}");
        assert_eq!(
            check(&snapshot, human(2), node(2), now()),
            Err(Refusal::NoGrantManage(node(2))),
            "{name}"
        );
        assert_eq!(
            check(&snapshot, ai(1), node(2), now()),
            Err(Refusal::NotHuman),
            "{name}"
        );
    }
    // Being allowed everything else there changes nothing.
    for capability in [SESSION_MANAGE, NODE_MANAGE, EXEC] {
        world.grant(user(2), 2, capability, Effect::Allow);
    }
    world.grant(user(3), 1, GRANT_MANAGE, Effect::Allow);
    for (name, check) in rules {
        let snapshot = world.snapshot();
        assert!(
            check(&snapshot, human(2), node(2), now()).is_err(),
            "{name}"
        );
        // Granted the say over grants above: it holds below.
        assert_eq!(check(&snapshot, human(3), node(2), now()), Ok(()), "{name}");
        assert!(
            check(&snapshot, human(3), node(3), now()).is_err(),
            "{name}"
        );
    }
}

// ───────────────────────── inside a session ─────────────────────────

/// A session of account 2 about node `about`, on machine `machine`.
fn session(about: u128, machine: u128) -> SessionFacts {
    SessionFacts {
        owner: account(2),
        node: node(about),
        machine: node(machine),
        watchable: true,
    }
}

/// root(0) ─ 1 (a repository) · 2 (a development machine) · 3 (a production machine)
fn workshop() -> World {
    let mut world = World::tree(&[(1, 0), (2, 0), (3, 0)]);
    world.policy(0, AiPolicy::Full);
    world.grant(user(1), 0, VIEW, Effect::Allow);
    world.grant(user(1), 0, GRANT_MANAGE, Effect::Allow);
    world.grant(user(2), 0, VIEW, Effect::Allow);
    world.grant(user(2), 0, SESSION_MANAGE, Effect::Allow);
    world
}

#[test]
fn a_sessions_ai_does_on_its_machine_what_the_policy_there_says() {
    let mut world = workshop();
    let ai_in = |world: &World, about, machine| {
        world
            .snapshot()
            .session_ai(&session(about, machine), now())
            .unwrap()
    };
    let free = ai_in(&world, 1, 2);
    assert_eq!((free.shell, free.files), (Effect::Allow, Effect::Allow));
    assert!(free.acts && !free.halted);

    // A production machine where an AI asks first: its commands wait for
    // the person, its changes to the working directory do not.
    world.policy(3, AiPolicy::Approval);
    let careful = ai_in(&world, 1, 3);
    assert_eq!(
        (careful.shell, careful.files),
        (Effect::Approval, Effect::Allow)
    );
    assert!(careful.acts);
    // The other way round: the repository asks, the machine does not.
    world.policy(1, AiPolicy::Approval);
    let asked = ai_in(&world, 1, 2);
    assert_eq!(
        (asked.shell, asked.files),
        (Effect::Allow, Effect::Approval)
    );

    // Read only: it looks, and neither runs nor changes anything.
    world.policy(3, AiPolicy::Read);
    let reading = ai_in(&world, 1, 3);
    assert_eq!(reading.shell, Effect::Deny);
    assert!(reading.acts);
    // Off, on either: it does nothing at all there.
    world.policy(3, AiPolicy::Off);
    let off = ai_in(&world, 1, 3);
    assert_eq!((off.shell, off.files), (Effect::Deny, Effect::Deny));
    assert!(!off.acts && !off.halted);
}

#[test]
fn an_emergency_stop_on_the_machine_or_on_what_it_is_about_stops_a_sessions_ai() {
    for halted_node in [0, 1, 3] {
        let mut world = workshop();
        world.halt(halted_node);
        let stopped = world.snapshot().session_ai(&session(1, 3), now()).unwrap();
        assert_eq!((stopped.shell, stopped.files), (Effect::Deny, Effect::Deny));
        assert!(
            !stopped.acts && stopped.halted,
            "stop on node {halted_node}"
        );
    }
    // A stop elsewhere is not about this session.
    let mut world = workshop();
    world.halt(2);
    let untouched = world.snapshot().session_ai(&session(1, 3), now()).unwrap();
    assert!(untouched.acts && !untouched.halted);
    assert_eq!(untouched.shell, Effect::Allow);
}

#[test]
fn a_sessions_ai_never_does_more_than_its_owner_may() {
    let mut world = workshop();
    // The owner lost the machine since the session was started.
    world.grant(user(2), 3, SESSION_MANAGE, Effect::Deny);
    let ai = world.snapshot().session_ai(&session(1, 3), now()).unwrap();
    assert_eq!(ai.shell, Effect::Deny);
    assert_eq!(ai.files, Effect::Allow);
    // The owner narrowed their own AI on the repository.
    world.grant(ai_of(2), 1, SESSION_MANAGE, Effect::Approval);
    let ai = world.snapshot().session_ai(&session(1, 2), now()).unwrap();
    assert_eq!(ai.files, Effect::Approval);
}

// ───────────────────────── for any world ─────────────────────────

fn any_effect() -> impl Strategy<Value = Effect> {
    prop_oneof![
        Just(Effect::Allow),
        Just(Effect::Approval),
        Just(Effect::Deny)
    ]
}

fn any_policy() -> impl Strategy<Value = AiPolicy> {
    prop_oneof![
        Just(AiPolicy::Off),
        Just(AiPolicy::Read),
        Just(AiPolicy::Approval),
        Just(AiPolicy::Full)
    ]
}

const COMMANDS: [&[&str]; 4] = [
    &["docker", "logs", "web"],
    &["/usr/bin/docker", "logs", "web"],
    &["rm", "-rf", "x"],
    &["sh", "-c", "docker logs web"],
];
const PATTERNS: [&str; 4] = ["docker logs **", "docker **", "rm **", "sh **"];

proptest! {
    /// Whatever the rules: a person gets exactly what the grants say, made
    /// stricter by the rules that narrow; an AI never gets more than its
    /// owner would; and a rule lifts at most an approval, never a denial.
    #[test]
    fn rules_only_narrow_except_to_excuse_an_ai_from_asking(
        policies in prop::collection::vec(any_policy(), 3),
        owner_effect in any_effect(),
        ai_grant in prop::option::of(any_effect()),
        rules in prop::collection::vec((0u128..3, 0usize..PATTERNS.len(), any_effect()), 0..6),
        halted in prop::option::weighted(0.15, 0u128..3),
        command in 0usize..COMMANDS.len(),
    ) {
        // root(0) ─ 1 ─ 2, asked about node 2.
        let mut world = World::tree(&[(1, 0), (2, 1)]);
        for (number, policy) in policies.into_iter().enumerate() {
            world.policy(number as u128, policy);
        }
        world.grant(user(1), 0, VIEW, Effect::Allow);
        world.grant(user(1), 0, EXEC, owner_effect);
        if let Some(effect) = ai_grant {
            world.grant(ai_of(1), 1, EXEC, effect);
        }
        for (node_number, pattern, effect) in rules {
            world.rule(node_number, PATTERNS[pattern], effect);
        }
        if let Some(node_number) = halted {
            world.halt(node_number);
        }
        let snapshot = world.snapshot();
        let command = argv(COMMANDS[command]);
        let ask = |actor| {
            let request = Request { actor, node: node(2), capability: EXEC, now: now() };
            snapshot.decide_operation(&request, Some(&command)).unwrap()
        };
        let person = ask(human(1));
        let machine = ask(ai(1));

        // A person: the grants, and nothing less strict.
        prop_assert!(person.effect >= person.base.effect);
        prop_assert_eq!(person.base.effect, owner_effect);
        // An AI never does more than its owner.
        prop_assert!(machine.effect >= person.effect);
        // A denial is never lifted, for anyone.
        if machine.base.effect == Effect::Deny {
            prop_assert_eq!(machine.effect, Effect::Deny);
        }
        // Less strict than the base only as an excuse from asking, by an
        // allow rule, for an AI whose owner is allowed outright.
        if machine.effect < machine.base.effect {
            prop_assert_eq!(machine.base.effect, Effect::Approval);
            prop_assert_eq!(machine.effect, Effect::Allow);
            prop_assert_eq!(machine.rule.map(|rule| rule.effect), Some(Effect::Allow));
            prop_assert_eq!(owner_effect, Effect::Allow);
            prop_assert!(ai_grant.is_none_or(|effect| effect == Effect::Allow));
        }
        // Without a matching rule nothing changes.
        if machine.rule.is_none() {
            prop_assert_eq!(machine.effect, machine.base.effect);
        }
    }
}
