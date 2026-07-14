BEGIN;

DELETE FROM ne_policies WHERE profile_id = 31;
DELETE FROM ne_lan WHERE profile_id = 31;
DELETE FROM ne_wan WHERE profile_id = 31;
DELETE FROM ne_profiles WHERE id = 31;

INSERT INTO ne_profiles (id, name, description, weight_enable, latency_enable, loss_enable, created_by)
VALUES (31, 'profile31', 'L2 GCM-256 isolate', TRUE, FALSE, FALSE, 'seed');

INSERT INTO ne_policies (
    id, profile_id, priority, action, proto,
    src_ip, invert_src_ip, dst_ip, invert_dst_ip,
    src_port, dst_port, created_by
) VALUES
(
    3101, 31, 1, 'L2', 'tcp/udp',
    ARRAY['192.168.50.3/32']::text[], FALSE,
    ARRAY['192.168.50.2/32']::text[], FALSE,
    ARRAY['7004']::text[], NULL, 'seed'
),
(
    3102, 31, 2, 'L2', 'tcp/udp',
    ARRAY['192.168.60.3/32']::text[], FALSE,
    ARRAY['192.168.60.2/32']::text[], FALSE,
    ARRAY['7010']::text[], NULL, 'seed'
),
(
    3109, 31, 9, 'bypass', NULL,
    NULL, FALSE, NULL, FALSE,
    NULL, NULL, 'seed'
);

INSERT INTO ne_lan (interface, subnet, profile_id, created_by) VALUES
    ('enp6s0', '192.168.60.0/24', 31, 'seed'),
    ('enp5s0', '192.168.50.0/24', 31, 'seed');

INSERT INTO ne_wan (interface, profile_id, dst_ip, weight, created_by) VALUES
    ('eno2', 31, NULL, 50, 'seed'),
    ('eno4', 31, NULL, 50, 'seed');

SELECT setval(pg_get_serial_sequence('ne_profiles', 'id')::regclass,
    COALESCE((SELECT MAX(id) FROM ne_profiles), 1), true);

COMMIT;
