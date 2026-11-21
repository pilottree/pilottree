create table orders (id serial primary key, placed_at timestamptz not null default now(), total_cents bigint not null);
