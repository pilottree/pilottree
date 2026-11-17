-- Whether a node is production: its own environment, or the nearest one
-- above it. One definition, for the rollout of agents, for sessions and for
-- what the console says.
CREATE FUNCTION node_is_production(target uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
    WITH RECURSIVE up AS (
        SELECT id, parent_id, environment, 0 AS depth FROM node WHERE id = target
        UNION ALL
        SELECT n.id, n.parent_id, n.environment, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
    )
    SELECT COALESCE((SELECT e.is_production FROM up JOIN environment e ON e.key = up.environment
                     ORDER BY up.depth LIMIT 1), false)
$$;
