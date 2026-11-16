//! Properties that hold for any tree and any set of grants, checked on
//! random worlds, and the implementation compared with the reference.

mod common;

use common::*;
use pilottree_core::authz::{Actor, AiPolicy, Effect, Grant, GrantId, NodeEntry, Subject};
use proptest::prelude::*;
use uuid::Uuid;

const ACCOUNTS: u128 = 3;
const ROLES: u128 = 2;

fn effect() -> impl Strategy<Value = Effect> {
    prop_oneof![
        Just(Effect::Allow),
        Just(Effect::Approval),
        Just(Effect::Deny)
    ]
}

fn policy() -> impl Strategy<Value = AiPolicy> {
    prop_oneof![
        Just(AiPolicy::Off),
        Just(AiPolicy::Read),
        Just(AiPolicy::Approval),
        Just(AiPolicy::Full)
    ]
}

fn subject() -> impl Strategy<Value = Subject> {
    prop_oneof![
        (1..=ACCOUNTS).prop_map(user),
        (1..=ROLES).prop_map(members_of),
        (1..=ACCOUNTS).prop_map(ai_of),
    ]
}

fn actor() -> impl Strategy<Value = Actor> {
    prop_oneof![(1..=ACCOUNTS).prop_map(human), (1..=ACCOUNTS).prop_map(ai)]
}

fn capability() -> impl Strategy<Value = &'static str> {
    (0..CAPABILITIES.len()).prop_map(|index| CAPABILITIES[index].0)
}

/// A grant on one of `nodes` nodes; a third of them expire, some already have.
fn grant(nodes: u128) -> impl Strategy<Value = Grant> {
    let expiry = prop_oneof![2 => Just(None), 1 => (-3i64..=3).prop_map(|minutes| Some(minutes_from_now(minutes)))];
    (subject(), 0..nodes, capability(), effect(), expiry).prop_map(
        |(subject, node_number, capability, effect, expires_at)| Grant {
            id: GrantId(Uuid::nil()),
            subject,
            node: node(node_number),
            capability: capability.into(),
            effect,
            expires_at,
        },
    )
}

/// A random world: up to seven nodes, three accounts, two roles.
fn world() -> impl Strategy<Value = World> {
    (1..=7u128).prop_flat_map(|nodes| {
        // Each node hangs under one with a smaller number, so node 0 is the root.
        let parents: Vec<_> = (1..nodes).map(|child| 0..child).collect();
        let policies = prop::collection::vec(prop::option::weighted(0.4, policy()), nodes as usize);
        let halts = prop::collection::vec(prop::bool::weighted(0.08), nodes as usize);
        let members = prop::collection::vec((1..=ROLES, 1..=ACCOUNTS), 0..5);
        let grants = prop::collection::vec(grant(nodes), 0..28);
        (parents, policies, halts, members, grants).prop_map(
            |(parents, policies, halts, members, grants)| {
                let mut world = World {
                    accounts: (1..=ACCOUNTS).map(account).collect(),
                    ..World::default()
                };
                for (number, ai_policy) in policies.into_iter().enumerate() {
                    let parent = number.checked_sub(1).map(|index| node(parents[index]));
                    world.nodes.push(NodeEntry {
                        id: node(number as u128),
                        parent,
                        ai_policy,
                    });
                }
                for (number, halted) in halts.into_iter().enumerate() {
                    if halted {
                        world.halts.push(node(number as u128));
                    }
                }
                for (role_number, account_number) in members {
                    world.member(role_number, account_number);
                }
                for (index, grant) in grants.into_iter().enumerate() {
                    world.grants.push(Grant {
                        id: GrantId(Uuid::from_u128(0x4000 + index as u128)),
                        ..grant
                    });
                }
                world
            },
        )
    })
}

/// A world and a question about it.
fn question() -> impl Strategy<Value = (World, Actor, u128, &'static str)> {
    world().prop_flat_map(|world| {
        let nodes = world.nodes.len() as u128;
        (Just(world), actor(), 0..nodes, capability())
    })
}

/// Every question that can be asked of a world.
fn every_question(world: &World) -> Vec<(Actor, u128, &'static str)> {
    let mut questions = Vec::new();
    for number in 1..=ACCOUNTS {
        for actor in [human(number), ai(number)] {
            for node_number in 0..world.nodes.len() as u128 {
                for (capability, _, _) in CAPABILITIES {
                    questions.push((actor, node_number, capability));
                }
            }
        }
    }
    questions
}

fn answers(world: &World) -> Vec<Effect> {
    let snapshot = world.snapshot();
    every_question(world)
        .into_iter()
        .map(|(actor, node_number, capability)| {
            let request = pilottree_core::authz::Request {
                actor,
                node: node(node_number),
                capability,
                now: now(),
            };
            snapshot.evaluate(&request).unwrap().effect
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(600))]

    #[test]
    fn the_implementation_agrees_with_the_reference(world in world()) {
        let snapshot = world.snapshot();
        for (actor, node_number, capability) in every_question(&world) {
            let request = pilottree_core::authz::Request { actor, node: node(node_number), capability, now: now() };
            let decided = snapshot.evaluate(&request).unwrap().effect;
            let expected = reference::decide(&world, actor, node(node_number), capability, now());
            prop_assert_eq!(decided, expected, "{:?} on node {} for {}", actor, node_number, capability);
        }
    }

    #[test]
    fn an_ai_never_gets_more_than_its_owner((world, _, node_number, capability) in question(), owner in 1..=ACCOUNTS) {
        let of_ai = world.effect(ai(owner), node_number, capability);
        let of_owner = world.effect(human(owner), node_number, capability);
        prop_assert!(of_ai >= of_owner, "the AI got {:?}, its owner {:?}", of_ai, of_owner);
    }

    #[test]
    fn nothing_is_allowed_in_a_world_without_grants(world in world()) {
        let empty = World { grants: Vec::new(), ..world };
        prop_assert!(answers(&empty).into_iter().all(|effect| effect == Effect::Deny));
    }

    #[test]
    fn adding_a_denial_never_widens_anything(world in world(), subject in subject(), node_number in 0..7u128, capability in capability()) {
        let before = answers(&world);
        let mut after = world.clone();
        after.grant(subject, node_number % world.nodes.len() as u128, capability, Effect::Deny);
        for (was, is) in before.into_iter().zip(answers(&after)) {
            prop_assert!(is >= was, "{:?} became {:?}", was, is);
        }
    }

    #[test]
    fn an_expired_grant_is_as_good_as_absent(world in world()) {
        let mut without = world.clone();
        without.grants.retain(|grant| grant.is_active(now()));
        prop_assert_eq!(answers(&world), answers(&without));
    }

    #[test]
    fn only_grants_on_the_way_to_the_root_and_to_the_actor_matter((world, actor, node_number, capability) in question()) {
        let snapshot = world.snapshot();
        let mut path = vec![node(node_number)];
        while let Some(parent) = world.nodes.iter().find(|entry| entry.id == *path.last().unwrap()).unwrap().parent {
            path.push(parent);
        }
        let account_of = |actor: Actor| match actor { Actor::Human(id) | Actor::Ai { owner: id } => id };
        let mut trimmed = world.clone();
        trimmed.grants.retain(|grant| {
            let about_actor = match grant.subject {
                Subject::Account(id) | Subject::AiOf(id) => id == account_of(actor),
                Subject::Role(role) => world.role_members.contains(&(role, account_of(actor))),
            };
            path.contains(&grant.node) && about_actor
        });
        let request = pilottree_core::authz::Request { actor, node: node(node_number), capability, now: now() };
        prop_assert_eq!(snapshot.evaluate(&request).unwrap().effect, trimmed.snapshot().evaluate(&request).unwrap().effect);
    }

    #[test]
    fn a_stricter_policy_never_widens_and_never_touches_people(world in world(), node_number in 0..7u128) {
        let node_number = node_number % world.nodes.len() as u128;
        let order = [AiPolicy::Full, AiPolicy::Approval, AiPolicy::Read, AiPolicy::Off];
        let mut previous: Option<Vec<Effect>> = None;
        for policy in order {
            let mut changed = world.clone();
            changed.policy(node_number, policy);
            let now_answers = answers(&changed);
            if let Some(looser) = previous {
                for (((actor, _, _), was), is) in every_question(&world).into_iter().zip(looser).zip(&now_answers) {
                    prop_assert!(*is >= was);
                    if matches!(actor, Actor::Human(_)) {
                        prop_assert_eq!(*is, was);
                    }
                }
            }
            previous = Some(now_answers);
        }
    }

    #[test]
    fn an_emergency_stop_denies_every_ai_below_it_and_no_person((world, _, node_number, _) in question()) {
        let before = answers(&world);
        let mut stopped = world.clone();
        stopped.halt(node_number);
        let questions = every_question(&world);
        for (((actor, on, _), was), is) in questions.into_iter().zip(before).zip(answers(&stopped)) {
            let mut below = false;
            let mut current = Some(node(on));
            while let Some(id) = current {
                below |= id == node(node_number);
                current = world.nodes.iter().find(|entry| entry.id == id).unwrap().parent;
            }
            match actor {
                Actor::Human(_) => prop_assert_eq!(is, was),
                Actor::Ai { .. } if below => prop_assert_eq!(is, Effect::Deny),
                Actor::Ai { .. } => prop_assert_eq!(is, was),
            }
        }
    }
}
