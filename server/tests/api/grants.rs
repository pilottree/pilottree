//! Grants, AI policy, roles and the simulation, through the API.

use serde_json::json;
use time::Duration;
use time::format_description::well_known::Rfc3339;

use crate::harness::{Client, TestApp};
use crate::id;

#[tokio::test]
async fn nobody_hands_out_what_they_do_not_have() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let team = owner.node(root, "folder", "team").await;
    let (mut dee, dee_account) = app.join(&mut owner, "dee", &["member"]).await;
    let (mut eve, eve_account) = app.join(&mut owner, "eve", &["member"]).await;
    let eve_subject = ("account", eve_account.id);

    // Dee is made the delegate for the team: she manages grants there and may read, not execute.
    for capability in ["read", "grant.manage"] {
        owner
            .grant(team, ("account", dee_account.id), capability, "allow")
            .await
            .ok();
    }

    dee.grant(team, eve_subject, "exec", "allow")
        .await
        .refused(403, "capability_not_held");
    dee.grant(team, eve_subject, "exec", "approval")
        .await
        .refused(403, "capability_not_held");
    dee.grant(team, ("account", dee_account.id), "exec", "allow")
        .await
        .refused(403, "capability_not_held");
    dee.grant(root, eve_subject, "read", "allow")
        .await
        .refused(403, "no_grant_manage");
    eve.grant(team, eve_subject, "read", "allow")
        .await
        .refused(403, "no_grant_manage");

    let before = app.events().await;
    let granted = dee.grant(team, eve_subject, "read", "allow").await.ok();
    assert_eq!(app.event_types_since(before).await, ["grant.created"]);
    assert_eq!(
        eve.simulated(eve_account.id, team, false, "read").await,
        "allow"
    );
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "read").await,
        "deny"
    );

    // Narrowing needs no more than the say over grants.
    let denial = dee.grant(team, eve_subject, "exec", "deny").await.ok();
    // Lifting a denial is handing the capability out.
    dee.delete(&format!("/api/v1/grants/{}", id(&denial["id"])))
        .await
        .refused(403, "capability_not_held");
    dee.delete(&format!("/api/v1/grants/{}", id(&granted["id"])))
        .await
        .ok();
    assert_eq!(
        eve.simulated(eve_account.id, team, false, "read").await,
        "deny"
    );

    // What the API itself refuses.
    let before = app.events().await;
    owner
        .grant(team, eve_subject, "exec", "allow")
        .await
        .refused(409, "grant_exists");
    owner
        .grant(team, eve_subject, "view", "approval")
        .await
        .refused(400, "view_cannot_require_approval");
    owner
        .grant(team, eve_subject, "fly", "allow")
        .await
        .refused(400, "invalid_change");
    owner
        .grant(team, eve_subject, "read", "maybe")
        .await
        .refused(400, "invalid_effect");
    owner
        .grant(team, ("account", uuid::Uuid::new_v4()), "read", "allow")
        .await
        .refused(404, "not_found");
    owner
        .grant(
            team,
            ("role", app.role_id("platform_admin").await),
            "read",
            "allow",
        )
        .await
        .refused(404, "not_found");
    owner
        .grant(uuid::Uuid::new_v4(), eve_subject, "read", "allow")
        .await
        .refused(400, "invalid_change");
    assert_eq!(
        app.events().await,
        before,
        "a refused change leaves no event"
    );

    // The project keeps an owner.
    let grants = owner
        .get(&format!("/api/v1/nodes/{root}/grants"))
        .await
        .ok();
    let owners_grant = grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["capability"] == "grant.manage" && g["subject"]["label"] == "Project owner")
        .unwrap()["id"]
        .clone();
    owner
        .delete(&format!("/api/v1/grants/{}", id(&owners_grant)))
        .await
        .refused(409, "no_project_owner_left");
    let owner_role = app.role_id("project_owner").await;
    // Denying the owners the sight of the root would take the rest with it.
    owner
        .grant(root, ("role", owner_role), "view", "deny")
        .await
        .refused(409, "no_project_owner_left");
    owner
        .delete(&format!("/api/v1/roles/{owner_role}/members/{}", olivia.id))
        .await
        .refused(409, "no_project_owner_left");

    // The delegate sees the grants of her subtree, inherited ones marked; others see none.
    let listed = dee.get(&format!("/api/v1/nodes/{team}/grants")).await.ok();
    let listed = listed["grants"].as_array().unwrap();
    assert!(
        listed
            .iter()
            .any(|g| g["inherited"] == true && g["node_name"] == "Test project")
    );
    assert!(
        listed
            .iter()
            .any(|g| g["inherited"] == false && g["subject"]["username"] == "eve")
    );
    eve.get(&format!("/api/v1/nodes/{team}/grants"))
        .await
        .refused(403, "no_grant_manage");
    dee.get(&format!("/api/v1/nodes/{root}/grants"))
        .await
        .refused(403, "no_grant_manage");
}

#[tokio::test]
async fn a_grant_ends_at_its_expiry() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let (mut eve, eve_account) = app.join(&mut owner, "eve", &["member"]).await;
    let grant = |expires_at: time::OffsetDateTime| {
        json!({
            "subject_type": "account", "subject_id": eve_account.id, "capability": "exec", "effect": "allow",
            "expires_at": expires_at.format(&Rfc3339).unwrap(), "reason": "two days of contract work",
        })
    };
    let path = format!("/api/v1/nodes/{root}/grants");
    owner
        .post(&path, grant(app.now() - Duration::minutes(1)))
        .await
        .refused(400, "invalid_expiry");
    owner
        .post(&path, grant(app.now() + Duration::hours(1)))
        .await
        .ok();
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "exec").await,
        "allow"
    );

    app.advance(Duration::hours(2));
    let mut eve = Client::sign_in(&app, &eve_account).await;
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "exec").await,
        "deny"
    );
    let listed = Client::sign_in(&app, &olivia).await.get(&path).await.ok();
    let expired = listed["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["capability"] == "exec" && g["subject"]["username"] == "eve")
        .unwrap()
        .clone();
    assert_eq!(expired["expired"], true);
    assert_eq!(expired["reason"], "two days of contract work");

    // The expired grant does not stand in the way of a new one.
    let mut owner = Client::sign_in(&app, &olivia).await;
    owner
        .post(&path, grant(app.now() + Duration::hours(1)))
        .await
        .ok();
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "exec").await,
        "allow"
    );
}

#[tokio::test]
async fn an_ai_gets_the_strictest_of_owner_policy_and_its_own_grants() {
    let app = TestApp::new().await;
    let (mut owner, olivia) = app.set_up().await;
    let root = app.root().await;
    let production = owner.node(root, "folder", "production").await;
    let playground = owner.node(root, "folder", "playground").await;

    // The root asks a person first.
    assert_eq!(
        owner.simulated(olivia.id, production, true, "read").await,
        "allow"
    );
    assert_eq!(
        owner.simulated(olivia.id, production, true, "exec").await,
        "approval"
    );
    assert_eq!(
        owner
            .simulated(olivia.id, production, true, "grant.manage")
            .await,
        "deny"
    );
    assert_eq!(
        owner
            .simulated(olivia.id, production, false, "grant.manage")
            .await,
        "allow"
    );

    let policy = |node| format!("/api/v1/nodes/{node}/ai-policy");
    let before = app.events().await;
    owner
        .put(&policy(playground), json!({ "policy": "full" }))
        .await
        .ok();
    owner
        .put(&policy(production), json!({ "policy": "read" }))
        .await
        .ok();
    assert_eq!(
        app.event_types_since(before).await,
        ["ai_policy.changed", "ai_policy.changed"]
    );
    assert_eq!(
        owner.simulated(olivia.id, playground, true, "exec").await,
        "allow"
    );
    assert_eq!(
        owner.simulated(olivia.id, production, true, "exec").await,
        "deny"
    );
    owner
        .put(&policy(production), json!({ "policy": null }))
        .await
        .ok();
    assert_eq!(
        owner.simulated(olivia.id, production, true, "exec").await,
        "approval",
        "as the root again"
    );
    owner
        .put(&policy(root), json!({ "policy": null }))
        .await
        .refused(400, "root_needs_a_policy");
    owner
        .put(&policy(root), json!({ "policy": "yolo" }))
        .await
        .refused(400, "invalid_policy");

    // A grant to her AI narrows it further, and only it.
    owner
        .grant(playground, ("ai_of", olivia.id), "exec", "deny")
        .await
        .ok();
    assert_eq!(
        owner.simulated(olivia.id, playground, true, "exec").await,
        "deny"
    );
    assert_eq!(
        owner.simulated(olivia.id, playground, false, "exec").await,
        "allow"
    );

    // The explanation names its three parts.
    let reply = owner
        .get(&format!(
            "/api/v1/authz/simulate?account={}&node={playground}&ai=true",
            olivia.id
        ))
        .await
        .ok();
    let exec = reply["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["key"] == "exec")
        .unwrap()
        .clone();
    assert_eq!(exec["capability"]["kind"], "ai");
    assert_eq!(exec["capability"]["owner"]["effect"], "allow");
    assert_eq!(exec["capability"]["policy"]["policy"], "full");
    assert_eq!(exec["capability"]["policy"]["node_id"], json!(playground));
    assert_eq!(exec["capability"]["ai_grant"]["effect"], "deny");
    let deciding = id(&exec["capability"]["ai_grant"]["grants"][0]);
    assert!(
        reply["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| id(&g["id"]) == deciding && g["subject"]["type"] == "ai_of")
    );
    assert_eq!(reply["node_names"][root.to_string()], "Test project");

    // Others: a member may ask about herself, not about someone else.
    let (mut mia, mia_account) = app.join(&mut owner, "mia", &["member"]).await;
    assert_eq!(
        mia.simulated(mia_account.id, production, false, "view")
            .await,
        "allow"
    );
    mia.get(&format!(
        "/api/v1/authz/simulate?account={}&node={production}",
        olivia.id
    ))
    .await
    .refused(403, "no_grant_manage");
    mia.put(&policy(production), json!({ "policy": "full" }))
        .await
        .refused(403, "no_grant_manage");
    mia.get(&format!("/api/v1/nodes/{production}/effective"))
        .await
        .refused(403, "no_grant_manage");
    let everyone = owner
        .get(&format!("/api/v1/nodes/{production}/effective"))
        .await
        .ok();
    let rows = everyone["accounts"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["username"], "mia");
    assert_eq!(rows[0]["effects"]["view"], "allow");
    assert_eq!(rows[0]["effects"]["exec"], "deny");
}

#[tokio::test]
async fn project_roles_are_the_project_owners_not_the_platform_administrators() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let (_, pat_account) = app.join(&mut owner, "pat", &["member"]).await;
    let (mut eve, eve_account) = app.join(&mut owner, "eve", &["member"]).await;
    owner
        .post(
            "/api/v1/admin/platform-admins",
            json!({ "account_id": pat_account.id }),
        )
        .await
        .ok();
    let mut pat = Client::sign_in(&app, &pat_account).await;
    pat.get("/api/v1/admin/accounts").await.ok();

    // Administering the platform gives Pat nothing on the tree, and no way to take it.
    let owner_role = app.role_id("project_owner").await;
    let join = json!({ "account_id": pat_account.id });
    pat.post(&format!("/api/v1/roles/{owner_role}/members"), join.clone())
        .await
        .refused(403, "not_project_owner");
    pat.post("/api/v1/admin/invites", json!({ "roles": [owner_role] }))
        .await
        .refused(403, "not_project_owner");
    pat.post("/api/v1/roles", json!({ "key": "mine", "name": "Mine" }))
        .await
        .refused(403, "not_project_owner");
    pat.grant(root, ("account", pat_account.id), "exec", "allow")
        .await
        .refused(403, "no_grant_manage");
    assert_eq!(
        pat.get("/api/v1/tree").await.ok()["nodes"][0]["can"]["grant_manage"],
        false
    );
    // The platform's own role is not reachable through the project's routes.
    let admin_role = app.role_id("platform_admin").await;
    owner
        .post(&format!("/api/v1/roles/{admin_role}/members"), join)
        .await
        .refused(404, "not_found");

    // The owner makes a role, grants to it, and adds Eve.
    let ops = id(&owner
        .post(
            "/api/v1/roles",
            json!({ "key": "ops", "name": "Operations" }),
        )
        .await
        .ok()["id"]);
    owner
        .post("/api/v1/roles", json!({ "key": "ops", "name": "Again" }))
        .await
        .refused(409, "already_exists");
    owner.grant(root, ("role", ops), "exec", "allow").await.ok();
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "exec").await,
        "deny"
    );
    let before = app.events().await;
    owner
        .post(
            &format!("/api/v1/roles/{ops}/members"),
            json!({ "account_id": eve_account.id }),
        )
        .await
        .ok();
    assert_eq!(app.event_types_since(before).await, ["role.member_added"]);
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "exec").await,
        "allow"
    );
    let listed = owner.get("/api/v1/roles").await.ok();
    let role = listed["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "ops")
        .unwrap()
        .clone();
    assert_eq!(role["members"][0]["username"], "eve");

    owner
        .delete(&format!("/api/v1/roles/{ops}/members/{}", eve_account.id))
        .await
        .ok();
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "exec").await,
        "deny"
    );
    owner
        .post(
            &format!("/api/v1/roles/{ops}/members"),
            json!({ "account_id": eve_account.id }),
        )
        .await
        .ok();
    assert_eq!(
        owner.delete(&format!("/api/v1/roles/{ops}")).await.ok()["grants_revoked"],
        1
    );
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "exec").await,
        "deny"
    );
    owner
        .delete(&format!("/api/v1/roles/{owner_role}"))
        .await
        .refused(409, "built_in_role");
}

#[tokio::test]
async fn a_change_made_by_another_server_is_seen_at_the_next_request() {
    let app = TestApp::new().await;
    let (mut owner, _) = app.set_up().await;
    let root = app.root().await;
    let (mut eve, eve_account) = app.join(&mut owner, "eve", &["member"]).await;
    assert_eq!(
        eve.simulated(eve_account.id, root, false, "view").await,
        "allow"
    );
    // Straight into the database, as a second server instance would write it.
    sqlx::query("UPDATE node_grant SET revoked_at = now() WHERE subject_type = 'role' AND capability = 'view' AND subject_id = $1")
        .bind(app.role_id("member").await)
        .execute(&app.pool)
        .await
        .unwrap();
    eve.get(&format!(
        "/api/v1/authz/simulate?account={}&node={root}",
        eve_account.id
    ))
    .await
    .refused(404, "not_found");
    assert_eq!(eve.get("/api/v1/tree").await.ok()["nodes"], json!([]));
}
