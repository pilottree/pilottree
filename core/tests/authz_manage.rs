//! Who may change grants, roles, AI policies and the tree.

mod common;

use common::*;
use pilottree_core::authz::{Actor, Effect, GrantChange, GrantId, Refusal, RoleChange};
use uuid::Uuid;

/// root(0) ─ 1 ─ 2
///         └ 3
///
/// - account 1 is the project owner: in role 9, which is allowed `view`,
///   `exec`, `node.manage` and `grant.manage` on the root;
/// - account 2 is a delegate: allowed `view`, `read` and `grant.manage` on
///   node 1, and not `exec`;
/// - account 3 sees the tree and nothing more.
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    world.member(9, 1);
    for capability in [VIEW, EXEC, NODE_MANAGE, GRANT_MANAGE] {
        world.grant(members_of(9), 0, capability, Effect::Allow);
    }
    for capability in [VIEW, READ, GRANT_MANAGE] {
        world.grant(user(2), 1, capability, Effect::Allow);
    }
    world.grant(user(3), 0, VIEW, Effect::Allow);
    world
}

fn create(
    world: &World,
    actor: Actor,
    subject: pilottree_core::authz::Subject,
    node: u128,
    capability: &str,
    effect: Effect,
) -> Result<(), Refusal> {
    let grant = world.new_grant(subject, node, capability, effect, None);
    world
        .snapshot()
        .check_grant_change(actor, &GrantChange::Create(grant), now())
}

fn revoke(world: &World, actor: Actor, grant: GrantId) -> Result<(), Refusal> {
    world
        .snapshot()
        .check_grant_change(actor, &GrantChange::Revoke(grant), now())
}

#[test]
fn an_ai_changes_nothing() {
    let world = world();
    let snapshot = world.snapshot();
    assert_eq!(
        create(&world, ai(1), user(3), 1, EXEC, Effect::Allow),
        Err(Refusal::NotHuman)
    );
    assert_eq!(
        revoke(&world, ai(1), world.grants[0].id),
        Err(Refusal::NotHuman)
    );
    let join = RoleChange::Add {
        role: role(9),
        account: account(3),
    };
    assert_eq!(
        snapshot.check_role_change(ai(1), join, now()),
        Err(Refusal::NotHuman)
    );
    assert_eq!(
        snapshot.check_ai_policy_change(ai(1), node(1), now()),
        Err(Refusal::NotHuman)
    );
    assert_eq!(
        snapshot.check_node_move(ai(1), node(2), node(3), now()),
        Err(Refusal::NotHuman)
    );
}

#[test]
fn grant_manage_is_needed_on_the_grants_node() {
    let world = world();
    assert_eq!(
        create(&world, human(3), user(3), 1, READ, Effect::Allow),
        Err(Refusal::NoGrantManage(node(1)))
    );
    // The delegate's say stops at node 1 and below.
    assert_eq!(
        create(&world, human(2), user(3), 2, READ, Effect::Allow),
        Ok(())
    );
    assert_eq!(
        create(&world, human(2), user(3), 3, READ, Effect::Allow),
        Err(Refusal::NoGrantManage(node(3)))
    );
    assert_eq!(
        create(&world, human(2), user(3), 0, READ, Effect::Allow),
        Err(Refusal::NoGrantManage(node(0)))
    );
}

#[test]
fn nobody_hands_out_what_they_do_not_have() {
    let world = world();
    for effect in [Effect::Allow, Effect::Approval] {
        assert_eq!(
            create(&world, human(2), user(3), 1, EXEC, effect),
            Err(Refusal::CapabilityNotHeld(EXEC.into())),
            "{effect:?}"
        );
        // Not to themselves either.
        assert_eq!(
            create(&world, human(2), user(2), 1, EXEC, effect),
            Err(Refusal::CapabilityNotHeld(EXEC.into()))
        );
        assert_eq!(create(&world, human(2), user(3), 1, READ, effect), Ok(()));
    }
    // grant.manage is a capability like any other: the delegate holds it, and may pass it on.
    assert_eq!(
        create(&world, human(2), user(3), 2, GRANT_MANAGE, Effect::Allow),
        Ok(())
    );
}

#[test]
fn a_change_that_can_only_narrow_needs_grant_manage_alone() {
    let mut world = world();
    assert_eq!(
        create(&world, human(2), user(3), 1, EXEC, Effect::Deny),
        Ok(())
    );
    let allowance = world.grant(user(3), 2, EXEC, Effect::Allow);
    assert_eq!(revoke(&world, human(2), allowance), Ok(()));
}

#[test]
fn revoking_a_denial_or_an_approval_is_handing_out_the_capability() {
    let mut world = world();
    let on_delegate = world.grant(user(2), 1, EXEC, Effect::Deny);
    let on_other = world.grant(user(3), 2, EXEC, Effect::Approval);
    // The delegate cannot lift a restriction on a capability they lack — their own included.
    assert_eq!(
        revoke(&world, human(2), on_delegate),
        Err(Refusal::CapabilityNotHeld(EXEC.into()))
    );
    assert_eq!(
        revoke(&world, human(2), on_other),
        Err(Refusal::CapabilityNotHeld(EXEC.into()))
    );
    let on_read = world.grant(user(3), 2, READ, Effect::Deny);
    assert_eq!(revoke(&world, human(2), on_read), Ok(()));
}

#[test]
fn the_project_owner_may_make_any_grant_change() {
    let mut world = world();
    // A capability nobody holds yet: someone has to be able to hand it out first.
    assert_eq!(world.effect(human(1), 1, FLASH), Effect::Deny);
    assert_eq!(
        create(&world, human(1), user(3), 1, FLASH, Effect::Allow),
        Ok(())
    );
    assert_eq!(
        create(&world, human(2), user(3), 1, FLASH, Effect::Allow),
        Err(Refusal::CapabilityNotHeld(FLASH.into()))
    );

    // A delegate shuts the owner out of a subtree; the owner can still undo it.
    assert_eq!(
        create(
            &world,
            human(2),
            members_of(9),
            1,
            GRANT_MANAGE,
            Effect::Deny
        ),
        Ok(())
    );
    let lockout = world.grant(members_of(9), 1, GRANT_MANAGE, Effect::Deny);
    assert_eq!(world.effect(human(1), 2, GRANT_MANAGE), Effect::Deny);
    assert_eq!(revoke(&world, human(1), lockout), Ok(()));
    assert_eq!(
        create(&world, human(1), user(3), 2, EXEC, Effect::Allow),
        Ok(())
    );
}

#[test]
fn view_is_not_granted_with_approval() {
    let world = world();
    assert_eq!(
        create(&world, human(1), user(3), 1, VIEW, Effect::Approval),
        Err(Refusal::ViewCannotRequireApproval)
    );
}

#[test]
fn a_grant_that_does_not_exist_cannot_be_revoked() {
    let world = world();
    let missing = GrantId(Uuid::from_u128(7));
    assert_eq!(
        revoke(&world, human(1), missing),
        Err(Refusal::UnknownGrant(missing))
    );
}

#[test]
fn a_grant_on_something_unknown_is_refused() {
    let world = world();
    assert!(matches!(
        create(&world, human(1), user(3), 77, READ, Effect::Allow),
        Err(Refusal::Snapshot(_))
    ));
    assert!(matches!(
        create(&world, human(1), user(3), 1, "fly", Effect::Allow),
        Err(Refusal::Snapshot(_))
    ));
    assert!(matches!(
        create(&world, human(2), user(3), 77, READ, Effect::Allow),
        Err(Refusal::Authz(_))
    ));
}

#[test]
fn the_project_is_never_left_without_an_owner() {
    let world = world();
    let owners_grant = world
        .grants
        .iter()
        .find(|grant| grant.capability.as_str() == GRANT_MANAGE && grant.node == node(0))
        .unwrap()
        .id;
    let owners_view = world
        .grants
        .iter()
        .find(|grant| grant.capability.as_str() == VIEW && grant.node == node(0))
        .unwrap()
        .id;
    let refused = Err(Refusal::NoRootManagerLeft { at: now() });
    assert_eq!(revoke(&world, human(1), owners_grant), refused);
    // grant.manage needs view, so losing view on the root is losing it too.
    assert_eq!(revoke(&world, human(1), owners_view), refused);
    assert_eq!(
        create(
            &world,
            human(1),
            members_of(9),
            0,
            GRANT_MANAGE,
            Effect::Deny
        ),
        refused
    );
    assert_eq!(
        create(&world, human(1), user(1), 0, VIEW, Effect::Deny),
        refused
    );
    let leave = RoleChange::Remove {
        role: role(9),
        account: account(1),
    };
    assert_eq!(
        world.snapshot().check_role_change(human(1), leave, now()),
        refused
    );

    // With a second owner, the first may go.
    let mut world = world;
    world.member(9, 4);
    assert_eq!(
        world.snapshot().check_role_change(human(1), leave, now()),
        Ok(())
    );
    assert_eq!(
        world.snapshot().check_role_change(human(4), leave, now()),
        Ok(())
    );
}

#[test]
fn an_owner_whose_grant_expires_does_not_count_after_it_does() {
    // The only other owner is temporary: once their grant expires nobody is left.
    let mut world = world();
    let expiry = minutes_from_now(60);
    world.grant(user(4), 0, VIEW, Effect::Allow);
    world.grant_until(user(4), 0, GRANT_MANAGE, Effect::Allow, Some(expiry));
    assert_eq!(world.snapshot().root_manager_gap(now()), None);
    let leave = RoleChange::Remove {
        role: role(9),
        account: account(1),
    };
    assert_eq!(
        world.snapshot().check_role_change(human(4), leave, now()),
        Err(Refusal::NoRootManagerLeft { at: expiry })
    );

    // A denial that starts no gap now can still open one later: account 1 is
    // denied for an hour while account 4's grant runs out after half of it.
    let mut world = self::world();
    world.grant(user(4), 0, VIEW, Effect::Allow);
    let short = minutes_from_now(30);
    world.grant_until(user(4), 0, GRANT_MANAGE, Effect::Allow, Some(short));
    let denial = world.new_grant(members_of(9), 0, GRANT_MANAGE, Effect::Deny, Some(expiry));
    assert_eq!(
        world
            .snapshot()
            .check_grant_change(human(4), &GrantChange::Create(denial.clone()), now()),
        Err(Refusal::NoRootManagerLeft { at: short })
    );
    // The same denial ending before account 4's grant leaves no gap.
    let brief = pilottree_core::authz::Grant {
        expires_at: Some(minutes_from_now(10)),
        ..denial
    };
    assert_eq!(
        world
            .snapshot()
            .check_grant_change(human(4), &GrantChange::Create(brief), now()),
        Ok(())
    );
}

#[test]
fn roles_are_the_project_owners_to_change() {
    let world = world();
    let snapshot = world.snapshot();
    let join = RoleChange::Add {
        role: role(9),
        account: account(2),
    };
    // Not even with grant.manage somewhere below: joining the owners' role would be taking it all.
    assert_eq!(
        snapshot.check_role_change(human(2), join, now()),
        Err(Refusal::NotRootManager)
    );
    assert_eq!(
        snapshot.check_role_change(human(3), join, now()),
        Err(Refusal::NotRootManager)
    );
    assert_eq!(snapshot.check_role_change(human(1), join, now()), Ok(()));
}

#[test]
fn the_ai_policy_is_set_by_whoever_manages_grants_on_the_node() {
    let world = world();
    let snapshot = world.snapshot();
    assert_eq!(
        snapshot.check_ai_policy_change(human(2), node(2), now()),
        Ok(())
    );
    assert_eq!(
        snapshot.check_ai_policy_change(human(2), node(3), now()),
        Err(Refusal::NoGrantManage(node(3)))
    );
    assert_eq!(
        snapshot.check_ai_policy_change(human(3), node(1), now()),
        Err(Refusal::NoGrantManage(node(1)))
    );
    assert_eq!(
        snapshot.check_ai_policy_change(human(1), node(3), now()),
        Ok(())
    );
}

#[test]
fn moving_a_node_needs_both_capabilities_at_both_ends() {
    let mut world = world();
    let check = |world: &World, actor: Actor, from: u128, to: u128| {
        world
            .snapshot()
            .check_node_move(actor, node(from), node(to), now())
    };
    assert_eq!(check(&world, human(1), 2, 3), Ok(()));
    assert_eq!(check(&world, human(1), 0, 3), Err(Refusal::RootCannotMove));
    assert_eq!(
        check(&world, human(1), 1, 2),
        Err(Refusal::WouldCreateCycle)
    );
    assert_eq!(
        check(&world, human(1), 1, 1),
        Err(Refusal::WouldCreateCycle)
    );
    assert!(matches!(
        check(&world, human(1), 2, 77),
        Err(Refusal::Authz(_))
    ));

    // The delegate manages grants under node 1, but not the tree.
    assert_eq!(
        check(&world, human(2), 2, 1),
        Err(Refusal::NoNodeManage(node(2)))
    );
    world.grant(user(2), 1, NODE_MANAGE, Effect::Allow);
    assert_eq!(check(&world, human(2), 2, 1), Ok(()));
    // Out of the delegate's subtree: nothing is theirs at the destination.
    assert_eq!(
        check(&world, human(2), 2, 3),
        Err(Refusal::NoNodeManage(node(3)))
    );
    world.grant(user(2), 3, VIEW, Effect::Allow);
    world.grant(user(2), 3, NODE_MANAGE, Effect::Allow);
    assert_eq!(
        check(&world, human(2), 2, 3),
        Err(Refusal::NoGrantManage(node(3)))
    );
}

#[test]
fn the_last_owner_cannot_be_removed_as_an_account() {
    let mut world = world();
    let refused = Err(Refusal::NoRootManagerLeft { at: now() });
    assert_eq!(
        world.snapshot().check_account_removal(account(1), now()),
        refused
    );
    assert_eq!(
        world.snapshot().check_account_removal(account(2), now()),
        Ok(())
    );
    world.member(9, 4);
    assert_eq!(
        world.snapshot().check_account_removal(account(1), now()),
        Ok(())
    );
}
