-- GuardLynx schema upgrade to v8.8.0 — generated 2026-10-30 13:05 UTC
-- Additive only: creates missing tables/indexes/columns. Never drops or rewrites data. Safe to run twice.
-- Apply as the application's database user:  psql -U sentinel -d s88_up -f upgrade-v8.8.0.sql

BEGIN;

-- 92 table(s) to create, 1586 column(s) to add (full schema)

-- table acme_challenges
CREATE TABLE IF NOT EXISTS acme_challenges (
	token VARCHAR(255) NOT NULL, 
	key_authorization TEXT NOT NULL, 
	domain VARCHAR(255), 
	cert_id INTEGER, 
	expires_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (token)
);

-- table agent_enrollments
CREATE TABLE IF NOT EXISTS agent_enrollments (
	id SERIAL NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	group_name VARCHAR, 
	created_by VARCHAR, 
	expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	used_at TIMESTAMP WITH TIME ZONE, 
	used_from_ip VARCHAR, 
	revoked BOOLEAN NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table agent_groups
CREATE TABLE IF NOT EXISTS agent_groups (
	id SERIAL NOT NULL, 
	group_name VARCHAR NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (group_name)
);

-- table agent_posture
CREATE TABLE IF NOT EXISTS agent_posture (
	agent_name VARCHAR(255) NOT NULL, 
	os_family VARCHAR(16), 
	collected_at TIMESTAMP WITH TIME ZONE, 
	received_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_version VARCHAR(32), 
	posture JSONB NOT NULL, 
	errors JSONB, 
	PRIMARY KEY (agent_name)
);

-- table agents
CREATE TABLE IF NOT EXISTS agents (
	id SERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	mac_address VARCHAR, 
	host_name VARCHAR, 
	main_ip VARCHAR, 
	all_ips JSONB, 
	os VARCHAR, 
	release VARCHAR, 
	version VARCHAR, 
	machine_architecture VARCHAR, 
	status VARCHAR, 
	group_id INTEGER, 
	is_active BOOLEAN, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	deactivated_at TIMESTAMP WITHOUT TIME ZONE, 
	last_seen_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	UNIQUE (agent_name)
);

-- table ai_agent_policies
CREATE TABLE IF NOT EXISTS ai_agent_policies (
	agent_name VARCHAR(255) NOT NULL, 
	mode VARCHAR(16) NOT NULL, 
	overrides JSONB NOT NULL, 
	allowed_processes JSONB NOT NULL, 
	notes TEXT, 
	version INTEGER NOT NULL, 
	applied_version INTEGER, 
	applied_at TIMESTAMP WITH TIME ZONE, 
	applied_detail JSONB, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (agent_name)
);

-- table ai_block_events
CREATE TABLE IF NOT EXISTS ai_block_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	process_name VARCHAR(255), 
	process_executable VARCHAR(1024), 
	user_name VARCHAR(255), 
	provider_name VARCHAR(120), 
	remote_host VARCHAR(255), 
	remote_ip VARCHAR(64), 
	remote_port INTEGER, 
	action VARCHAR(16) NOT NULL, 
	policy_version INTEGER, 
	PRIMARY KEY (id)
);

-- table ai_flows
CREATE TABLE IF NOT EXISTS ai_flows (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	process_name VARCHAR(255) NOT NULL, 
	process_executable VARCHAR(1024), 
	user_name VARCHAR(255), 
	provider_name VARCHAR(120) NOT NULL, 
	category VARCHAR(40), 
	remote_host VARCHAR(255) NOT NULL, 
	remote_ip VARCHAR(64), 
	remote_port INTEGER, 
	direction VARCHAR(16), 
	hits BIGINT NOT NULL, 
	bytes_out BIGINT NOT NULL, 
	bytes_in BIGINT NOT NULL, 
	sanctioned BOOLEAN NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	matched_by VARCHAR(16), 
	match_detail VARCHAR(255), 
	first_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_ai_flow_route UNIQUE (agent_name, process_name, provider_name, remote_host)
);

-- table ai_provider_ips
CREATE TABLE IF NOT EXISTS ai_provider_ips (
	id BIGSERIAL NOT NULL, 
	provider_name VARCHAR(120) NOT NULL, 
	domain VARCHAR(255) NOT NULL, 
	ip VARCHAR(64) NOT NULL, 
	first_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_ai_provider_ip UNIQUE (provider_name, domain, ip)
);

-- table ai_providers
CREATE TABLE IF NOT EXISTS ai_providers (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	vendor VARCHAR(120), 
	category VARCHAR(40) NOT NULL, 
	domains JSONB NOT NULL, 
	ip_prefixes JSONB NOT NULL, 
	process_hints JSONB NOT NULL, 
	ports JSONB NOT NULL, 
	sanctioned BOOLEAN NOT NULL, 
	policy VARCHAR(16) NOT NULL, 
	notes TEXT, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table alert_routing_rules
CREATE TABLE IF NOT EXISTS alert_routing_rules (
	id SERIAL NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	match_severity JSONB, 
	match_change JSONB, 
	match_source JSONB, 
	match_category JSONB, 
	channels JSONB NOT NULL, 
	escalate_after_minutes INTEGER, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table apm_db_live
CREATE TABLE IF NOT EXISTS apm_db_live (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	engine VARCHAR(16), 
	service_name VARCHAR(255), 
	session_id VARCHAR(64), 
	user_name VARCHAR(128), 
	client_addr VARCHAR(128), 
	client_port INTEGER, 
	program VARCHAR(255), 
	state VARCHAR(64), 
	wait_class VARCHAR(64), 
	wait_event VARCHAR(255), 
	elapsed_ms FLOAT, 
	digest VARCHAR(64), 
	statement TEXT, 
	blocked_by VARCHAR(255), 
	db_name VARCHAR(128), 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table apm_db_statements
CREATE TABLE IF NOT EXISTS apm_db_statements (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	engine VARCHAR(16), 
	service_name VARCHAR(255), 
	interval_s FLOAT, 
	digest VARCHAR(64), 
	statement TEXT, 
	db_name VARCHAR(128), 
	user_name VARCHAR(128), 
	calls BIGINT NOT NULL, 
	total_ms FLOAT NOT NULL, 
	mean_ms FLOAT, 
	max_ms FLOAT, 
	rows BIGINT, 
	extra JSONB, 
	findings JSONB, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table apm_gateway_requests
CREATE TABLE IF NOT EXISTS apm_gateway_requests (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	gateway_id INTEGER, 
	gateway_name VARCHAR(120), 
	request_id VARCHAR(64), 
	site_id INTEGER, 
	host VARCHAR(255), 
	client_ip VARCHAR(64), 
	country VARCHAR(8), 
	method VARCHAR(12), 
	path VARCHAR(512), 
	status INTEGER, 
	rt_ms FLOAT, 
	uct_ms FLOAT, 
	uht_ms FLOAT, 
	urt_ms FLOAT, 
	upstream_addr VARCHAR(128), 
	tls VARCHAR(16), 
	bytes BIGINT, 
	user_agent VARCHAR(300), 
	waf_verdict VARCHAR(16), 
	waf_rules JSONB, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table apm_ip_geo
CREATE TABLE IF NOT EXISTS apm_ip_geo (
	ip VARCHAR(64) NOT NULL, 
	country VARCHAR(8), 
	city VARCHAR(128), 
	source VARCHAR(16), 
	resolved_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (ip)
);

-- table apm_plans
CREATE TABLE IF NOT EXISTS apm_plans (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	engine VARCHAR(16), 
	service_name VARCHAR(255), 
	plan_key VARCHAR(64) NOT NULL, 
	digest VARCHAR(64), 
	statement TEXT, 
	plan JSONB, 
	requested_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table apm_request_evidence
CREATE TABLE IF NOT EXISTS apm_request_evidence (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	request_id VARCHAR(64), 
	agent_name VARCHAR(255) NOT NULL, 
	component VARCHAR(8) NOT NULL, 
	source VARCHAR(512), 
	line TEXT NOT NULL, 
	rule_id VARCHAR(16), 
	severity VARCHAR(16), 
	extra JSONB, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table apm_slos
CREATE TABLE IF NOT EXISTS apm_slos (
	id SERIAL NOT NULL, 
	name VARCHAR(160) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	site VARCHAR(255), 
	path_pattern VARCHAR(255), 
	agent_name VARCHAR(255), 
	service_name VARCHAR(255), 
	threshold_ms FLOAT, 
	target_pct FLOAT NOT NULL, 
	window_days INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table apm_sources
CREATE TABLE IF NOT EXISTS apm_sources (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	kind VARCHAR(8) NOT NULL, 
	engine VARCHAR(16), 
	name VARCHAR(512) NOT NULL, 
	site VARCHAR(255), 
	status VARCHAR(16), 
	detail JSONB, 
	hint TEXT, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_apm_source UNIQUE (agent_name, kind, name)
);

-- table apm_transactions
CREATE TABLE IF NOT EXISTS apm_transactions (
	id SERIAL NOT NULL, 
	name VARCHAR(160) NOT NULL, 
	site VARCHAR(255), 
	method VARCHAR(12), 
	pattern VARCHAR(255) NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_apm_transaction_name UNIQUE (name)
);

-- table apm_web_requests
CREATE TABLE IF NOT EXISTS apm_web_requests (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	agent_ip VARCHAR(64), 
	server VARCHAR(16), 
	site VARCHAR(255), 
	log_path VARCHAR(512), 
	request_id VARCHAR(64), 
	client_ip VARCHAR(64), 
	method VARCHAR(12), 
	path VARCHAR(512), 
	status INTEGER, 
	bytes BIGINT, 
	user_agent VARCHAR(300), 
	rt_ms FLOAT, 
	urt_ms FLOAT, 
	uct_ms FLOAT, 
	uht_ms FLOAT, 
	upstream_addr VARCHAR(128), 
	upstream_status VARCHAR(32), 
	tls VARCHAR(16), 
	sample_reason VARCHAR(16), 
	weight FLOAT NOT NULL, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table apm_web_rollups
CREATE TABLE IF NOT EXISTS apm_web_rollups (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	server VARCHAR(16), 
	site VARCHAR(255), 
	method VARCHAR(12), 
	route VARCHAR(200), 
	count INTEGER NOT NULL, 
	errors_5xx INTEGER NOT NULL, 
	errors_4xx INTEGER NOT NULL, 
	rt_n INTEGER NOT NULL, 
	rt_sum FLOAT NOT NULL, 
	rt_max FLOAT, 
	rt_p50 FLOAT, 
	rt_p95 FLOAT, 
	up_n INTEGER NOT NULL, 
	up_sum FLOAT NOT NULL, 
	up_max FLOAT, 
	up_p50 FLOAT, 
	up_p95 FLOAT, 
	uct_n INTEGER NOT NULL, 
	uct_sum FLOAT NOT NULL, 
	bytes BIGINT NOT NULL, 
	hist JSONB, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table appserver_events
CREATE TABLE IF NOT EXISTS appserver_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	service_name VARCHAR NOT NULL, 
	category VARCHAR, 
	engine VARCHAR, 
	server VARCHAR, 
	backend VARCHAR, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	detected BOOLEAN, 
	running BOOLEAN, 
	process_pid INTEGER, 
	exe_path VARCHAR, 
	auth_method VARCHAR, 
	inspect_error VARCHAR, 
	system_resources JSONB, 
	target_name VARCHAR, 
	app_host VARCHAR, 
	app_port INTEGER, 
	app_version VARCHAR, 
	server_state VARCHAR, 
	heap_pct FLOAT, 
	heap_used BIGINT, 
	gc_time_ms BIGINT, 
	thread_count INTEGER, 
	datasource_wait_total BIGINT, 
	deployments_ok INTEGER, 
	deployments_total INTEGER, 
	uptime_ms BIGINT, 
	connectivity_version JSONB, 
	jvm JSONB, 
	threads JSONB, 
	thread_pools JSONB, 
	datasources JSONB, 
	deployments JSONB, 
	health_summary JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table assets
CREATE TABLE IF NOT EXISTS assets (
	id SERIAL NOT NULL, 
	asset_key VARCHAR(128) NOT NULL, 
	display_name VARCHAR(255) NOT NULL, 
	asset_class VARCHAR(64) NOT NULL, 
	environment VARCHAR(32), 
	owner VARCHAR(128), 
	location VARCHAR(128), 
	criticality VARCHAR(16), 
	os_family VARCHAR(64), 
	os_version VARCHAR(64), 
	agent_name VARCHAR, 
	managed BOOLEAN NOT NULL, 
	discovered_via VARCHAR(64), 
	first_seen TIMESTAMP WITH TIME ZONE, 
	last_seen TIMESTAMP WITH TIME ZONE, 
	tags JSONB, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (asset_key)
);

-- table audit_logs
CREATE TABLE IF NOT EXISTS audit_logs (
	id BIGSERIAL NOT NULL, 
	actor_id INTEGER, 
	actor_email VARCHAR, 
	actor_role VARCHAR, 
	action VARCHAR NOT NULL, 
	target_type VARCHAR, 
	target_id VARCHAR, 
	outcome VARCHAR NOT NULL, 
	source_ip VARCHAR, 
	user_agent VARCHAR, 
	detail JSONB, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table auth_events
CREATE TABLE IF NOT EXISTS auth_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR NOT NULL, 
	severity VARCHAR NOT NULL, 
	tags JSONB, 
	collector VARCHAR, 
	username VARCHAR, 
	user_terminal VARCHAR, 
	user_session_id VARCHAR, 
	process_pid INTEGER, 
	process_name VARCHAR, 
	auth_method VARCHAR, 
	auth_source_ip VARCHAR, 
	auth_source_port INTEGER, 
	auth_failure_reason VARCHAR, 
	auth_sudo_command VARCHAR, 
	auth_pam_module VARCHAR, 
	auth_session_type VARCHAR, 
	mitre_tactic VARCHAR, 
	mitre_technique VARCHAR, 
	notes VARCHAR, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table blocked_ips
CREATE TABLE IF NOT EXISTS blocked_ips (
	id BIGSERIAL NOT NULL, 
	ip VARCHAR(64) NOT NULL, 
	reason TEXT, 
	source VARCHAR(16) NOT NULL, 
	created_by VARCHAR(255), 
	active BOOLEAN NOT NULL, 
	hits BIGINT NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	released_at TIMESTAMP WITH TIME ZONE, 
	released_by VARCHAR(255), 
	direction VARCHAR(8) NOT NULL, 
	scope VARCHAR(8) NOT NULL, 
	scope_groups JSONB NOT NULL, 
	scope_agents JSONB NOT NULL, 
	blocked_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table capacity_monitoring_events
CREATE TABLE IF NOT EXISTS capacity_monitoring_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	cpu_percent FLOAT, 
	cpu_count INTEGER, 
	cpu_per_core JSONB, 
	memory_percent FLOAT, 
	memory_used_mb FLOAT, 
	memory_total_mb FLOAT, 
	memory_available_mb FLOAT, 
	swap_percent FLOAT, 
	disk_percent FLOAT, 
	disk_used_gb FLOAT, 
	disk_total_gb FLOAT, 
	disk_free_gb FLOAT, 
	disk_percent_max FLOAT, 
	disk_partitions JSONB, 
	bandwidth_mbps FLOAT, 
	bytes_sent_total BIGINT, 
	bytes_recv_total BIGINT, 
	active_connections INTEGER, 
	connections_by_protocol JSONB, 
	disk_read_mbps FLOAT, 
	disk_write_bytes_total BIGINT, 
	disk_read_bytes_total BIGINT, 
	top_cpu_process JSONB, 
	top_memory_process JSONB, 
	agent_cpu_percent FLOAT, 
	agent_rss_mb FLOAT, 
	agent_num_threads INTEGER, 
	agent_open_files FLOAT, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table channel_accounts
CREATE TABLE IF NOT EXISTS channel_accounts (
	id SERIAL NOT NULL, 
	label VARCHAR(100) NOT NULL, 
	channel_type VARCHAR(20) NOT NULL, 
	identifier VARCHAR(255) NOT NULL, 
	credentials_enc TEXT NOT NULL, 
	is_verified BOOLEAN, 
	is_active BOOLEAN, 
	created_at TIMESTAMP WITHOUT TIME ZONE, 
	updated_at TIMESTAMP WITHOUT TIME ZONE, 
	PRIMARY KEY (id)
);

-- table communication_channels
CREATE TABLE IF NOT EXISTS communication_channels (
	id SERIAL NOT NULL, 
	name VARCHAR, 
	type VARCHAR NOT NULL, 
	value VARCHAR NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table compliance_attestations
CREATE TABLE IF NOT EXISTS compliance_attestations (
	id SERIAL NOT NULL, 
	control_id VARCHAR(64) NOT NULL, 
	statement TEXT NOT NULL, 
	evidence_date TIMESTAMP WITH TIME ZONE, 
	valid_until TIMESTAMP WITH TIME ZONE, 
	file_name VARCHAR(255), 
	file_type VARCHAR(128), 
	file_size INTEGER, 
	file_sha256 VARCHAR(64), 
	file_data BYTEA, 
	attested_by VARCHAR(255) NOT NULL, 
	attested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	revoked_at TIMESTAMP WITH TIME ZONE, 
	revoked_by VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table compliance_report_runs
CREATE TABLE IF NOT EXISTS compliance_report_runs (
	id SERIAL NOT NULL, 
	run_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	trigger VARCHAR(32), 
	summary JSONB, 
	duration_ms INTEGER, 
	status VARCHAR(16) NOT NULL, 
	PRIMARY KEY (id)
);

-- table credential_storage
CREATE TABLE IF NOT EXISTS credential_storage (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255), 
	engine VARCHAR(32) NOT NULL, 
	host VARCHAR(255) NOT NULL, 
	port INTEGER, 
	user_name VARCHAR(255), 
	password_enc TEXT, 
	service_name VARCHAR(255) NOT NULL, 
	dbname VARCHAR(255), 
	is_active BOOLEAN, 
	created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_cred_agent_engine_host_service UNIQUE (agent_name, engine, host, service_name)
);

-- table detection_rules
CREATE TABLE IF NOT EXISTS detection_rules (
	id SERIAL NOT NULL, 
	rule_id VARCHAR(64) NOT NULL, 
	name VARCHAR(160) NOT NULL, 
	category VARCHAR(32) NOT NULL, 
	description TEXT, 
	severity INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	params JSONB NOT NULL, 
	technique VARCHAR(32), 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (rule_id)
);

-- table dns_observations
CREATE TABLE IF NOT EXISTS dns_observations (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	hostname VARCHAR(255) NOT NULL, 
	ip VARCHAR(64) NOT NULL, 
	source VARCHAR(16), 
	hits BIGINT NOT NULL, 
	first_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_dns_observation UNIQUE (agent_name, hostname, ip)
);

-- table email_connectors
CREATE TABLE IF NOT EXISTS email_connectors (
	id SERIAL NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	config JSONB NOT NULL, 
	secret_enc TEXT, 
	poll_seconds INTEGER NOT NULL, 
	state JSONB NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	last_poll_at TIMESTAMP WITH TIME ZONE, 
	last_success_at TIMESTAMP WITH TIME ZONE, 
	last_error TEXT, 
	last_error_at TIMESTAMP WITH TIME ZONE, 
	messages_seen BIGINT NOT NULL, 
	mailboxes INTEGER NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table email_list_entries
CREATE TABLE IF NOT EXISTS email_list_entries (
	id SERIAL NOT NULL, 
	list_type VARCHAR(8) NOT NULL, 
	kind VARCHAR(8) NOT NULL, 
	value VARCHAR(320) NOT NULL, 
	note TEXT, 
	expires_at TIMESTAMP WITH TIME ZONE, 
	hits BIGINT NOT NULL, 
	last_hit_at TIMESTAMP WITH TIME ZONE, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_email_list_entry UNIQUE (list_type, kind, value)
);

-- table email_messages
CREATE TABLE IF NOT EXISTS email_messages (
	id BIGSERIAL NOT NULL, 
	received_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	connector_id INTEGER, 
	connector_kind VARCHAR(16) NOT NULL, 
	source VARCHAR(16) NOT NULL, 
	mailbox VARCHAR(320), 
	provider_id VARCHAR(512), 
	internet_message_id VARCHAR(998), 
	queue_id VARCHAR(64), 
	direction VARCHAR(16), 
	sender VARCHAR(320), 
	sender_name VARCHAR(320), 
	sender_domain VARCHAR(255), 
	reply_to VARCHAR(320), 
	return_path VARCHAR(320), 
	recipients JSONB, 
	recipient_count INTEGER, 
	subject TEXT, 
	snippet TEXT, 
	body_text TEXT, 
	headers JSONB, 
	auth JSONB, 
	urls JSONB, 
	attachments JSONB, 
	client_ip VARCHAR(64), 
	client_hostname VARCHAR(255), 
	helo VARCHAR(255), 
	size_bytes BIGINT, 
	delay_seconds VARCHAR(64), 
	status VARCHAR(32), 
	status_detail TEXT, 
	verdict VARCHAR(16) NOT NULL, 
	score INTEGER NOT NULL, 
	reasons JSONB, 
	flags JSONB, 
	action VARCHAR(16), 
	action_status VARCHAR(16), 
	action_detail TEXT, 
	folder VARCHAR(255), 
	quarantine_state VARCHAR(16) NOT NULL, 
	handled_by VARCHAR(255), 
	handled_at TIMESTAMP WITH TIME ZONE, 
	alerts JSONB, 
	PRIMARY KEY (id)
);

-- table email_policy
CREATE TABLE IF NOT EXISTS email_policy (
	id SERIAL NOT NULL, 
	rules JSONB NOT NULL, 
	org_domains JSONB NOT NULL, 
	options JSONB NOT NULL, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table email_senders
CREATE TABLE IF NOT EXISTS email_senders (
	entity VARCHAR(340) NOT NULL, 
	first_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	total BIGINT NOT NULL, 
	bad BIGINT NOT NULL, 
	PRIMARY KEY (entity)
);

-- table file_events
CREATE TABLE IF NOT EXISTS file_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR NOT NULL, 
	severity VARCHAR NOT NULL, 
	collector VARCHAR NOT NULL, 
	tags JSONB, 
	notes VARCHAR, 
	file_path VARCHAR, 
	file_name VARCHAR, 
	file_extension VARCHAR, 
	file_directory VARCHAR, 
	file_old_path VARCHAR, 
	file_old_sha256 VARCHAR, 
	file_size_bytes BIGINT, 
	file_inode BIGINT, 
	file_modified_at TIMESTAMP WITH TIME ZONE, 
	file_created_at TIMESTAMP WITH TIME ZONE, 
	file_permissions VARCHAR, 
	file_owner VARCHAR, 
	file_group VARCHAR, 
	file_sha256 VARCHAR, 
	file_sha1 VARCHAR, 
	file_md5 VARCHAR, 
	user_name VARCHAR, 
	user_uid INTEGER, 
	user_gid INTEGER, 
	user_effective_uid INTEGER, 
	user_effective_gid INTEGER, 
	user_home_dir VARCHAR, 
	user_shell VARCHAR, 
	risk_score FLOAT, 
	anomaly BOOLEAN, 
	ioc_match VARCHAR, 
	mitre_tactic VARCHAR, 
	mitre_technique VARCHAR, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table firewall_events
CREATE TABLE IF NOT EXISTS firewall_events (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	received_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	source_ip VARCHAR(64) NOT NULL, 
	device_name VARCHAR(128), 
	vendor VARCHAR(32) NOT NULL, 
	facility INTEGER, 
	severity INTEGER, 
	event_type VARCHAR(32) NOT NULL, 
	action VARCHAR(16), 
	direction VARCHAR(16), 
	protocol VARCHAR(16), 
	src_ip VARCHAR(64), 
	src_port INTEGER, 
	dst_ip VARCHAR(64), 
	dst_port INTEGER, 
	nat_src_ip VARCHAR(64), 
	nat_dst_ip VARCHAR(64), 
	src_zone VARCHAR(64), 
	dst_zone VARCHAR(64), 
	rule VARCHAR(128), 
	app VARCHAR(64), 
	user_name VARCHAR(128), 
	bytes_sent BIGINT, 
	bytes_recv BIGINT, 
	threat VARCHAR(255), 
	threat_severity VARCHAR(16), 
	message_id VARCHAR(32), 
	fields JSONB, 
	raw TEXT, 
	PRIMARY KEY (id)
);

-- table fly_events
CREATE TABLE IF NOT EXISTS fly_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	engine VARCHAR, 
	server VARCHAR, 
	backend VARCHAR, 
	category VARCHAR, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	detected BOOLEAN, 
	running BOOLEAN, 
	process_pid INTEGER, 
	exe_path VARCHAR, 
	service_name VARCHAR, 
	auth_method VARCHAR, 
	inspect_error VARCHAR, 
	system_resources JSONB, 
	target_name VARCHAR, 
	db_host VARCHAR, 
	db_port INTEGER, 
	db_version VARCHAR, 
	apps_total INTEGER, 
	machines_up INTEGER, 
	machines_down INTEGER, 
	regions INTEGER, 
	connectivity_version JSONB, 
	apps JSONB, 
	machines JSONB, 
	releases JSONB, 
	volumes_ips JSONB, 
	metrics_section JSONB, 
	health_summary JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table ip_block_agent_state
CREATE TABLE IF NOT EXISTS ip_block_agent_state (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	list_hash VARCHAR(64), 
	pushed_at TIMESTAMP WITH TIME ZONE, 
	applied_hash VARCHAR(64), 
	applied_at TIMESTAMP WITH TIME ZONE, 
	reported_at TIMESTAMP WITH TIME ZONE, 
	backend VARCHAR(32), 
	enforced BOOLEAN, 
	rules INTEGER, 
	error TEXT, 
	warnings JSONB NOT NULL, 
	detail JSONB NOT NULL, 
	skipped JSONB NOT NULL, 
	software JSONB NOT NULL, 
	PRIMARY KEY (id)
);

-- table ip_block_events
CREATE TABLE IF NOT EXISTS ip_block_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	block_ip VARCHAR(64), 
	remote_ip VARCHAR(64), 
	direction VARCHAR(8), 
	attempts INTEGER NOT NULL, 
	local_port INTEGER, 
	remote_port INTEGER, 
	protocol VARCHAR(8), 
	process_name VARCHAR(255), 
	process_executable VARCHAR(1024), 
	process_pid INTEGER, 
	user_name VARCHAR(255), 
	backend VARCHAR(32), 
	PRIMARY KEY (id)
);

-- table mongo_db_events
CREATE TABLE IF NOT EXISTS mongo_db_events (
	connectivity_version JSONB, 
	database_sizes JSONB, 
	active_connections JSONB, 
	session_summary JSONB, 
	sessions_by_user JSONB, 
	idle_sessions JSONB, 
	long_running_queries JSONB, 
	locks_blocking JSONB, 
	cache_hit_ratio JSONB, 
	memory JSONB, 
	resource_limits JSONB, 
	top_sql_elapsed JSONB, 
	top_sql_executions JSONB, 
	top_segments JSONB, 
	table_bloat JSONB, 
	index_usage JSONB, 
	dead_tuples_vacuum JSONB, 
	wal_checkpoint JSONB, 
	wraparound_risk JSONB, 
	replication_primary JSONB, 
	replication_delay JSONB, 
	standby_destinations JSONB, 
	alert_log_errors JSONB, 
	modified_parameters JSONB, 
	rman_backups JSONB, 
	system_resources JSONB, 
	health_summary JSONB, 
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	service_name VARCHAR NOT NULL, 
	engine VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	target_name VARCHAR, 
	db_host VARCHAR, 
	db_port INTEGER, 
	db_version VARCHAR, 
	current_database VARCHAR, 
	database_count INTEGER, 
	table_count INTEGER, 
	total_size_bytes BIGINT, 
	databases JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table mysql_db_events
CREATE TABLE IF NOT EXISTS mysql_db_events (
	basic_connectivity JSONB, 
	database_size JSONB, 
	active_connections JSONB, 
	locks_blocking JSONB, 
	replication_primary JSONB, 
	replication_delay JSONB, 
	cache_hit_ratio JSONB, 
	dead_tuples_vacuum JSONB, 
	index_usage JSONB, 
	transaction_wraparound JSONB, 
	wal_checkpoint JSONB, 
	table_bloat JSONB, 
	system_resources JSONB, 
	health_summary JSONB, 
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	service_name VARCHAR NOT NULL, 
	engine VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	target_name VARCHAR, 
	db_host VARCHAR, 
	db_port INTEGER, 
	db_version VARCHAR, 
	current_database VARCHAR, 
	database_count INTEGER, 
	table_count INTEGER, 
	total_size_bytes BIGINT, 
	databases JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table network_devices
CREATE TABLE IF NOT EXISTS network_devices (
	id SERIAL NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	host VARCHAR(128) NOT NULL, 
	vendor VARCHAR(32) NOT NULL, 
	role VARCHAR(32), 
	site VARCHAR(128), 
	lat VARCHAR(32), 
	lng VARCHAR(32), 
	snmp_version VARCHAR(8) NOT NULL, 
	snmp_port INTEGER NOT NULL, 
	snmp_community_enc TEXT, 
	snmp_user VARCHAR(64), 
	snmp_auth_key_enc TEXT, 
	snmp_priv_key_enc TEXT, 
	snmp_auth_proto VARCHAR(16), 
	snmp_priv_proto VARCHAR(16), 
	ssh_enabled BOOLEAN NOT NULL, 
	ssh_port INTEGER NOT NULL, 
	ssh_user VARCHAR(64), 
	ssh_password_enc TEXT, 
	enabled BOOLEAN NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	last_polled TIMESTAMP WITH TIME ZONE, 
	last_error VARCHAR(255), 
	sys_descr TEXT, 
	sys_name VARCHAR(128), 
	uptime_seconds BIGINT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (host)
);

-- table network_events
CREATE TABLE IF NOT EXISTS network_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR NOT NULL, 
	severity VARCHAR NOT NULL, 
	collector VARCHAR NOT NULL, 
	tags JSONB, 
	notes VARCHAR, 
	network_direction VARCHAR, 
	network_transport VARCHAR, 
	network_protocol VARCHAR, 
	network_src_ip VARCHAR, 
	network_src_port INTEGER, 
	network_dst_ip VARCHAR, 
	network_dst_port INTEGER, 
	network_connection_status VARCHAR, 
	network_is_private_ip BOOLEAN, 
	network_bytes_sent INTEGER, 
	network_bytes_recv INTEGER, 
	network_dns_query VARCHAR, 
	network_dns_response JSONB, 
	process_pid INTEGER, 
	process_ppid INTEGER, 
	process_name VARCHAR, 
	process_executable VARCHAR, 
	process_command_line VARCHAR, 
	process_user VARCHAR, 
	risk_score FLOAT, 
	anomaly BOOLEAN, 
	ioc_match VARCHAR, 
	mitre_tactic VARCHAR, 
	mitre_technique VARCHAR, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table oracle_db_events
CREATE TABLE IF NOT EXISTS oracle_db_events (
	sessions_current INTEGER, 
	sessions_active INTEGER, 
	sessions_blocked INTEGER, 
	is_cdb BOOLEAN, 
	uptime_seconds BIGINT, 
	database_role VARCHAR, 
	open_mode VARCHAR, 
	cache_hit_pct FLOAT, 
	library_hit_pct FLOAT, 
	dict_hit_pct FLOAT, 
	connectivity_version JSONB, 
	database_sizes JSONB, 
	active_connections JSONB, 
	session_summary JSONB, 
	sessions_by_user JSONB, 
	idle_sessions JSONB, 
	long_running_queries JSONB, 
	locks_blocking JSONB, 
	cache_hit_ratio JSONB, 
	memory JSONB, 
	resource_limits JSONB, 
	top_sql_elapsed JSONB, 
	top_sql_executions JSONB, 
	top_segments JSONB, 
	table_bloat JSONB, 
	index_usage JSONB, 
	dead_tuples_vacuum JSONB, 
	wal_checkpoint JSONB, 
	replication_primary JSONB, 
	replication_delay JSONB, 
	standby_destinations JSONB, 
	alert_log_errors JSONB, 
	modified_parameters JSONB, 
	rman_backups JSONB, 
	health_summary JSONB, 
	fast_recovery_area JSONB, 
	top_temp_sessions JSONB, 
	redo_log_switches JSONB, 
	archive_log_daily JSONB, 
	datafiles_offline JSONB, 
	failed_scheduler_jobs JSONB, 
	user_accounts JSONB, 
	wait_events JSONB, 
	long_operations JSONB, 
	invalid_objects JSONB, 
	workload_counters JSONB, 
	sql_patches JSONB, 
	key_parameters JSONB, 
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	service_name VARCHAR NOT NULL, 
	engine VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	target_name VARCHAR, 
	db_host VARCHAR, 
	db_port INTEGER, 
	db_version VARCHAR, 
	current_database VARCHAR, 
	database_count INTEGER, 
	table_count INTEGER, 
	total_size_bytes BIGINT, 
	databases JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table postgres_db_events
CREATE TABLE IF NOT EXISTS postgres_db_events (
	basic_connectivity JSONB, 
	database_size JSONB, 
	active_connections JSONB, 
	locks_blocking JSONB, 
	replication_primary JSONB, 
	replication_delay JSONB, 
	cache_hit_ratio JSONB, 
	dead_tuples_vacuum JSONB, 
	index_usage JSONB, 
	transaction_wraparound JSONB, 
	wal_checkpoint JSONB, 
	table_bloat JSONB, 
	system_resources JSONB, 
	health_summary JSONB, 
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	service_name VARCHAR NOT NULL, 
	engine VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	target_name VARCHAR, 
	db_host VARCHAR, 
	db_port INTEGER, 
	db_version VARCHAR, 
	current_database VARCHAR, 
	database_count INTEGER, 
	table_count INTEGER, 
	total_size_bytes BIGINT, 
	databases JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table process_events
CREATE TABLE IF NOT EXISTS process_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR NOT NULL, 
	severity VARCHAR NOT NULL, 
	collector VARCHAR NOT NULL, 
	tags JSONB, 
	notes VARCHAR, 
	process_pid INTEGER, 
	process_ppid INTEGER, 
	process_name VARCHAR, 
	process_executable VARCHAR, 
	process_command_line VARCHAR, 
	process_working_dir VARCHAR, 
	process_start_time TIMESTAMP WITH TIME ZONE, 
	process_user VARCHAR, 
	process_cpu_percent FLOAT, 
	process_memory_rss_mb FLOAT, 
	process_sha256 VARCHAR, 
	risk_score FLOAT, 
	anomaly BOOLEAN, 
	ioc_match VARCHAR, 
	mitre_tactic VARCHAR, 
	mitre_technique VARCHAR, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table redis_db_events
CREATE TABLE IF NOT EXISTS redis_db_events (
	uptime_seconds BIGINT, 
	connected_clients INTEGER, 
	used_memory_bytes BIGINT, 
	hit_ratio_pct FLOAT, 
	role VARCHAR, 
	connected_slaves INTEGER, 
	connectivity_version JSONB, 
	database_sizes JSONB, 
	active_connections JSONB, 
	long_running_queries JSONB, 
	locks_blocking JSONB, 
	replication_primary JSONB, 
	replication_delay JSONB, 
	cache_hit_ratio JSONB, 
	dead_tuples_vacuum JSONB, 
	index_usage JSONB, 
	wraparound_risk JSONB, 
	wal_checkpoint JSONB, 
	table_bloat JSONB, 
	system_resources JSONB, 
	health_summary JSONB, 
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	service_name VARCHAR NOT NULL, 
	engine VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	target_name VARCHAR, 
	db_host VARCHAR, 
	db_port INTEGER, 
	db_version VARCHAR, 
	current_database VARCHAR, 
	database_count INTEGER, 
	table_count INTEGER, 
	total_size_bytes BIGINT, 
	databases JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table regulatory_sources
CREATE TABLE IF NOT EXISTS regulatory_sources (
	id SERIAL NOT NULL, 
	code VARCHAR(64) NOT NULL, 
	name VARCHAR(255) NOT NULL, 
	kind VARCHAR(32) NOT NULL, 
	issuer VARCHAR(128), 
	version VARCHAR(64), 
	effective_from TIMESTAMP WITH TIME ZONE, 
	source_url VARCHAR(1024), 
	document_name VARCHAR(255), 
	document_sha256 VARCHAR(64), 
	last_sync_at TIMESTAMP WITH TIME ZONE, 
	sync_status VARCHAR(32), 
	sync_detail VARCHAR(255), 
	controls_total INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	uploaded_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (code)
);

-- table report_branding
CREATE TABLE IF NOT EXISTS report_branding (
	id SERIAL NOT NULL, 
	company_name VARCHAR(160) NOT NULL, 
	logo_png BYTEA, 
	logo_sha256 VARCHAR(64), 
	logo_width INTEGER, 
	logo_height INTEGER, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table response_policy
CREATE TABLE IF NOT EXISTS response_policy (
	id INTEGER NOT NULL, 
	auto_block_bots BOOLEAN NOT NULL, 
	bot_threshold INTEGER NOT NULL, 
	window_minutes INTEGER NOT NULL, 
	raise_alert BOOLEAN NOT NULL, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table scheduled_reports
CREATE TABLE IF NOT EXISTS scheduled_reports (
	id SERIAL NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	report_type VARCHAR(32) NOT NULL, 
	cadence VARCHAR(16) NOT NULL, 
	cron VARCHAR(64), 
	timezone VARCHAR(64) NOT NULL, 
	format VARCHAR(16) NOT NULL, 
	recipients JSONB NOT NULL, 
	channels JSONB, 
	filters JSONB, 
	enabled BOOLEAN NOT NULL, 
	last_run_at TIMESTAMP WITH TIME ZONE, 
	last_status VARCHAR(16), 
	last_error VARCHAR(255), 
	next_run_at TIMESTAMP WITH TIME ZONE, 
	run_time VARCHAR(5), 
	day_of_week INTEGER, 
	day_of_month INTEGER, 
	channel_ids JSONB, 
	sender_account_id INTEGER, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table security_alerts
CREATE TABLE IF NOT EXISTS security_alerts (
	id BIGSERIAL NOT NULL, 
	category VARCHAR, 
	rule_id VARCHAR, 
	severity INTEGER, 
	agent_name VARCHAR, 
	agent_ip VARCHAR, 
	entity VARCHAR, 
	event_count BIGINT, 
	first_seen TIMESTAMP WITH TIME ZONE, 
	last_seen TIMESTAMP WITH TIME ZONE, 
	detail VARCHAR, 
	technique VARCHAR, 
	phase VARCHAR, 
	status VARCHAR, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table services_credentials
CREATE TABLE IF NOT EXISTS services_credentials (
	id SERIAL NOT NULL, 
	agent_name VARCHAR, 
	engine VARCHAR, 
	service_name VARCHAR, 
	username VARCHAR, 
	password VARCHAR, 
	is_enable BOOLEAN, 
	PRIMARY KEY (id)
);

-- table software_block_events
CREATE TABLE IF NOT EXISTS software_block_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	rule_id BIGINT, 
	action VARCHAR(32), 
	process_name VARCHAR(255), 
	process_executable VARCHAR(1024), 
	process_sha256 VARCHAR(64), 
	process_pid INTEGER, 
	user_name VARCHAR(255), 
	remote_ip VARCHAR(64), 
	remote_port INTEGER, 
	direction VARCHAR(8), 
	attempts INTEGER NOT NULL, 
	detail TEXT, 
	PRIMARY KEY (id)
);

-- table software_blocks
CREATE TABLE IF NOT EXISTS software_blocks (
	id BIGSERIAL NOT NULL, 
	name VARCHAR(255) NOT NULL, 
	sha256 VARCHAR(64), 
	path VARCHAR(1024), 
	block_network BOOLEAN NOT NULL, 
	net_direction VARCHAR(8) NOT NULL, 
	net_target VARCHAR(8) NOT NULL, 
	net_ips JSONB NOT NULL, 
	net_label VARCHAR(255), 
	block_run BOOLEAN NOT NULL, 
	block_by_name BOOLEAN NOT NULL, 
	remove_exec_bit BOOLEAN NOT NULL, 
	allow_critical BOOLEAN NOT NULL, 
	scope VARCHAR(8) NOT NULL, 
	scope_groups JSONB NOT NULL, 
	scope_agents JSONB NOT NULL, 
	reason TEXT, 
	active BOOLEAN NOT NULL, 
	expires_at TIMESTAMP WITH TIME ZONE, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	released_at TIMESTAMP WITH TIME ZONE, 
	released_by VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table syslog_sources
CREATE TABLE IF NOT EXISTS syslog_sources (
	id SERIAL NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	vendor VARCHAR(32) NOT NULL, 
	ip VARCHAR(64) NOT NULL, 
	site VARCHAR(128), 
	lat VARCHAR(32), 
	lng VARCHAR(32), 
	enabled BOOLEAN NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE, 
	events_total BIGINT NOT NULL, 
	parse_errors BIGINT NOT NULL, 
	notes TEXT, 
	timezone VARCHAR(64), 
	rejected BIGINT NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table usb_events
CREATE TABLE IF NOT EXISTS usb_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR NOT NULL, 
	severity VARCHAR NOT NULL, 
	collector VARCHAR NOT NULL, 
	tags JSONB, 
	notes VARCHAR, 
	usb_device_path VARCHAR, 
	usb_mountpoint VARCHAR, 
	usb_fstype VARCHAR, 
	usb_mount_options VARCHAR, 
	usb_label VARCHAR, 
	usb_vendor VARCHAR, 
	usb_model VARCHAR, 
	usb_serial_number VARCHAR, 
	usb_size_bytes BIGINT, 
	usb_used_bytes BIGINT, 
	usb_transfer_delta_bytes BIGINT, 
	file_path VARCHAR, 
	file_name VARCHAR, 
	file_directory VARCHAR, 
	risk_score FLOAT, 
	anomaly BOOLEAN, 
	ioc_match VARCHAR, 
	mitre_tactic VARCHAR, 
	mitre_technique VARCHAR, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table user_dashboards
CREATE TABLE IF NOT EXISTS user_dashboards (
	id SERIAL NOT NULL, 
	user_id INTEGER NOT NULL, 
	board VARCHAR(64) NOT NULL, 
	layout JSONB NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_user_board UNIQUE (user_id, board)
);

-- table users
CREATE TABLE IF NOT EXISTS users (
	id SERIAL NOT NULL, 
	name VARCHAR, 
	email VARCHAR NOT NULL, 
	password VARCHAR NOT NULL, 
	role VARCHAR NOT NULL, 
	two_fa_enabled BOOLEAN, 
	two_fa_secret VARCHAR, 
	is_active BOOLEAN, 
	timezone VARCHAR(64), 
	PRIMARY KEY (id), 
	UNIQUE (email)
);

-- table vapt_findings
CREATE TABLE IF NOT EXISTS vapt_findings (
	id BIGSERIAL NOT NULL, 
	scan_id BIGINT NOT NULL, 
	target_id INTEGER NOT NULL, 
	fkey VARCHAR(64) NOT NULL, 
	check_id VARCHAR(64) NOT NULL, 
	title VARCHAR(300) NOT NULL, 
	severity VARCHAR(12) NOT NULL, 
	owasp VARCHAR(8) NOT NULL, 
	confidence VARCHAR(12) NOT NULL, 
	location VARCHAR(1024), 
	evidence JSONB NOT NULL, 
	impact TEXT, 
	remediation TEXT, 
	snippets JSONB NOT NULL, 
	"references" JSONB NOT NULL, 
	change VARCHAR(12), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table vapt_scans
CREATE TABLE IF NOT EXISTS vapt_scans (
	id BIGSERIAL NOT NULL, 
	target_id INTEGER NOT NULL, 
	base_url VARCHAR(512) NOT NULL, 
	hostname VARCHAR(255) NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	partial BOOLEAN NOT NULL, 
	progress INTEGER NOT NULL, 
	step VARCHAR(160), 
	options JSONB NOT NULL, 
	authorisation JSONB NOT NULL, 
	resolved_ips JSONB NOT NULL, 
	requested_by VARCHAR(255), 
	requested_by_id INTEGER, 
	previous_scan_id BIGINT, 
	risk_score INTEGER, 
	risk_rating VARCHAR(16), 
	counts JSONB NOT NULL, 
	summary JSONB NOT NULL, 
	error TEXT, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	started_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table vapt_targets
CREATE TABLE IF NOT EXISTS vapt_targets (
	id SERIAL NOT NULL, 
	base_url VARCHAR(512) NOT NULL, 
	hostname VARCHAR(255) NOT NULL, 
	label VARCHAR(160), 
	auth_method VARCHAR(16) NOT NULL, 
	authorised BOOLEAN NOT NULL, 
	authorised_at TIMESTAMP WITH TIME ZONE, 
	auth_expires_at TIMESTAMP WITH TIME ZONE, 
	verify_token VARCHAR(64) NOT NULL, 
	waf_site_id INTEGER, 
	waf_host_id INTEGER, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	last_scan_id BIGINT, 
	last_scan_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	UNIQUE (base_url)
);

-- table vapt_verifications
CREATE TABLE IF NOT EXISTS vapt_verifications (
	id BIGSERIAL NOT NULL, 
	target_id INTEGER NOT NULL, 
	method VARCHAR(16) NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	detail TEXT, 
	authoriser_name VARCHAR(200), 
	reference VARCHAR(200), 
	authorised_on DATE, 
	valid_until DATE, 
	scope_note TEXT, 
	recorded_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table waf_certificates
CREATE TABLE IF NOT EXISTS waf_certificates (
	id SERIAL NOT NULL, 
	site_id INTEGER, 
	name VARCHAR(160) NOT NULL, 
	source VARCHAR(16) NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	domains JSONB NOT NULL, 
	cert_pem TEXT, 
	chain_pem TEXT, 
	key_enc TEXT, 
	issuer VARCHAR(255), 
	subject VARCHAR(255), 
	serial VARCHAR(80), 
	fingerprint_sha256 VARCHAR(95), 
	key_type VARCHAR(24), 
	not_before TIMESTAMP WITH TIME ZONE, 
	not_after TIMESTAMP WITH TIME ZONE, 
	auto_renew BOOLEAN NOT NULL, 
	acme_directory VARCHAR(255), 
	acme_email VARCHAR(255), 
	acme_challenge VARCHAR(8), 
	acme_account_key_enc TEXT, 
	acme_account_url VARCHAR(255), 
	acme_order_url VARCHAR(255), 
	dns_records JSONB, 
	last_error TEXT, 
	last_attempt_at TIMESTAMP WITH TIME ZONE, 
	renewed_from_id INTEGER, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table waf_dns_changes
CREATE TABLE IF NOT EXISTS waf_dns_changes (
	id SERIAL NOT NULL, 
	provider_id INTEGER NOT NULL, 
	zone VARCHAR(255) NOT NULL, 
	changes JSONB NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	error TEXT, 
	applied_by VARCHAR(255), 
	applied_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	reverted_by VARCHAR(255), 
	reverted_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table waf_dns_providers
CREATE TABLE IF NOT EXISTS waf_dns_providers (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	credentials_enc TEXT, 
	credential_hint VARCHAR(32), 
	options JSONB NOT NULL, 
	zones JSONB NOT NULL, 
	last_test_at TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	last_error TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table waf_events
CREATE TABLE IF NOT EXISTS waf_events (
	id BIGSERIAL NOT NULL, 
	site_id INTEGER NOT NULL, 
	hostname VARCHAR(255), 
	rule_kind VARCHAR(24), 
	rule_name VARCHAR(160), 
	action VARCHAR(16), 
	src_ip VARCHAR(64), 
	src_country VARCHAR(8), 
	method VARCHAR(12), 
	path VARCHAR(1024), 
	user_agent VARCHAR(512), 
	status_code INTEGER, 
	severity VARCHAR(12), 
	detail TEXT, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table waf_gateway_groups
CREATE TABLE IF NOT EXISTS waf_gateway_groups (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	description TEXT, 
	mode VARCHAR(16) NOT NULL, 
	virtual_ip VARCHAR(64), 
	site_ids JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table waf_gateway_logs
CREATE TABLE IF NOT EXISTS waf_gateway_logs (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	gateway_id INTEGER, 
	gateway_name VARCHAR(120), 
	kind VARCHAR(16) NOT NULL, 
	level VARCHAR(8) NOT NULL, 
	message TEXT NOT NULL, 
	detail JSONB, 
	count INTEGER NOT NULL, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table waf_gateways
CREATE TABLE IF NOT EXISTS waf_gateways (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	token_sha256 VARCHAR(64) NOT NULL, 
	token_hint VARCHAR(12), 
	status VARCHAR(16) NOT NULL, 
	applied_version VARCHAR(32), 
	served_version VARCHAR(32), 
	last_error TEXT, 
	last_seen TIMESTAMP WITH TIME ZONE, 
	remote_ip VARCHAR(64), 
	public_ips JSONB, 
	nginx_version VARCHAR(64), 
	geoip BOOLEAN NOT NULL, 
	events_received BIGINT NOT NULL, 
	stats JSONB, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	group_id INTEGER, 
	agent_version VARCHAR(32), 
	served_at TIMESTAMP WITH TIME ZONE, 
	applied_at TIMESTAMP WITH TIME ZONE, 
	last_sync_at TIMESTAMP WITH TIME ZONE, 
	last_sync_result VARCHAR(24), 
	sync_failures INTEGER NOT NULL, 
	last_error_at TIMESTAMP WITH TIME ZONE, 
	geo JSONB, 
	node JSONB, 
	logs_received BIGINT NOT NULL, 
	bundle_warnings JSONB, 
	PRIMARY KEY (id), 
	UNIQUE (name), 
	UNIQUE (token_sha256)
);

-- table waf_hosts
CREATE TABLE IF NOT EXISTS waf_hosts (
	id SERIAL NOT NULL, 
	name VARCHAR(255) NOT NULL, 
	record_type VARCHAR(8) NOT NULL, 
	content VARCHAR(255) NOT NULL, 
	origin_port INTEGER, 
	origin_scheme VARCHAR(8) NOT NULL, 
	proxied BOOLEAN NOT NULL, 
	ttl VARCHAR(12) NOT NULL, 
	tags JSONB NOT NULL, 
	comment TEXT, 
	site_id INTEGER, 
	dns_status VARCHAR(24), 
	dns_answer JSONB, 
	dns_checked_at TIMESTAMP WITH TIME ZONE, 
	extra_values JSONB NOT NULL, 
	cert_id INTEGER, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table waf_pools
CREATE TABLE IF NOT EXISTS waf_pools (
	id SERIAL NOT NULL, 
	site_id INTEGER NOT NULL, 
	name VARCHAR(80) NOT NULL, 
	servers JSONB NOT NULL, 
	lb_method VARCHAR(16) NOT NULL, 
	host_header VARCHAR(16) NOT NULL, 
	host_header_value VARCHAR(255), 
	verify_origin_cert BOOLEAN NOT NULL, 
	sni_name VARCHAR(255), 
	health_path VARCHAR(255), 
	max_fails INTEGER NOT NULL, 
	fail_timeout_s INTEGER NOT NULL, 
	connect_timeout_s INTEGER NOT NULL, 
	read_timeout_s INTEGER NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_waf_pool_name UNIQUE (site_id, name)
);

-- table waf_redirects
CREATE TABLE IF NOT EXISTS waf_redirects (
	id SERIAL NOT NULL, 
	site_id INTEGER, 
	name VARCHAR(160) NOT NULL, 
	match_type VARCHAR(16) NOT NULL, 
	request_url VARCHAR(1024), 
	conditions JSONB NOT NULL, 
	joiner VARCHAR(4) NOT NULL, 
	target_url VARCHAR(2048) NOT NULL, 
	status_code INTEGER NOT NULL, 
	preserve_query BOOLEAN NOT NULL, 
	status VARCHAR(12) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	position INTEGER NOT NULL, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table waf_routes
CREATE TABLE IF NOT EXISTS waf_routes (
	id SERIAL NOT NULL, 
	site_id INTEGER NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	position INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	match JSONB NOT NULL, 
	action VARCHAR(16) NOT NULL, 
	pool_id INTEGER, 
	options JSONB NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table waf_rules
CREATE TABLE IF NOT EXISTS waf_rules (
	id SERIAL NOT NULL, 
	site_id INTEGER NOT NULL, 
	kind VARCHAR(24) NOT NULL, 
	name VARCHAR(160) NOT NULL, 
	action VARCHAR(16) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	config JSONB NOT NULL, 
	position INTEGER NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_waf_rule_site_kind_name UNIQUE (site_id, kind, name)
);

-- table waf_sites
CREATE TABLE IF NOT EXISTS waf_sites (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	hostname VARCHAR(255) NOT NULL, 
	upstream VARCHAR(255), 
	mode VARCHAR(16) NOT NULL, 
	tls BOOLEAN NOT NULL, 
	owner VARCHAR(120), 
	notes TEXT, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (hostname)
);

-- table waf_traffic_rollups
CREATE TABLE IF NOT EXISTS waf_traffic_rollups (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	gateway_id INTEGER, 
	site_id INTEGER, 
	hostname VARCHAR(255), 
	requests INTEGER NOT NULL, 
	blocked INTEGER NOT NULL, 
	monitored INTEGER NOT NULL, 
	rate_limited INTEGER NOT NULL, 
	bots_good INTEGER NOT NULL, 
	bots_automation INTEGER NOT NULL, 
	s2xx INTEGER NOT NULL, 
	s3xx INTEGER NOT NULL, 
	s4xx INTEGER NOT NULL, 
	s5xx INTEGER NOT NULL, 
	bytes_in BIGINT NOT NULL, 
	bytes_out BIGINT NOT NULL, 
	rt_n INTEGER NOT NULL, 
	rt_sum FLOAT NOT NULL, 
	rt_max FLOAT, 
	up_n INTEGER NOT NULL, 
	up_sum FLOAT NOT NULL, 
	up_max FLOAT, 
	hist JSONB, 
	up_hist JSONB, 
	top_paths JSONB, 
	top_countries JSONB, 
	top_status JSONB, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table waf_url_checks
CREATE TABLE IF NOT EXISTS waf_url_checks (
	id BIGSERIAL NOT NULL, 
	url TEXT NOT NULL, 
	host VARCHAR(255), 
	method VARCHAR(12), 
	verdict VARCHAR(16), 
	score INTEGER NOT NULL, 
	categories JSONB NOT NULL, 
	findings JSONB NOT NULL, 
	matched_site VARCHAR(255), 
	simulated_action VARCHAR(16), 
	checked_by VARCHAR(255), 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table web_inspect_config
CREATE TABLE IF NOT EXISTS web_inspect_config (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255), 
	server VARCHAR(32) NOT NULL, 
	target_name VARCHAR(255), 
	host VARCHAR(255) NOT NULL, 
	port INTEGER, 
	status_url VARCHAR(1024), 
	access_log VARCHAR(1024), 
	error_log VARCHAR(1024), 
	tls_hosts TEXT, 
	user_name VARCHAR(255), 
	password_enc TEXT, 
	is_active BOOLEAN NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_web_agent_server_host_target UNIQUE (agent_name, server, host, target_name)
);

-- table web_server_events
CREATE TABLE IF NOT EXISTS web_server_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR, 
	engine VARCHAR, 
	server VARCHAR, 
	category VARCHAR, 
	action VARCHAR NOT NULL, 
	outcome VARCHAR, 
	severity VARCHAR, 
	collector VARCHAR, 
	tags JSONB, 
	notes VARCHAR, 
	inspected BOOLEAN, 
	health_status VARCHAR, 
	detected BOOLEAN, 
	running BOOLEAN, 
	process_pid INTEGER, 
	exe_path VARCHAR, 
	service_name VARCHAR NOT NULL, 
	auth_method VARCHAR, 
	inspect_error VARCHAR, 
	system_resources JSONB, 
	target_name VARCHAR, 
	db_host VARCHAR, 
	db_port INTEGER, 
	db_version VARCHAR, 
	active_connections INTEGER, 
	requests_total BIGINT, 
	req_per_sec FLOAT, 
	busy_workers INTEGER, 
	idle_workers INTEGER, 
	uptime_seconds BIGINT, 
	error_rate_pct FLOAT, 
	config_ok BOOLEAN, 
	connectivity_version JSONB, 
	live_status JSONB, 
	vhosts_tls JSONB, 
	access_log JSONB, 
	error_log JSONB, 
	health_summary JSONB, 
	issues JSONB, 
	details JSONB, 
	timestamp TIMESTAMP WITH TIME ZONE, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table compliance_controls
CREATE TABLE IF NOT EXISTS compliance_controls (
	id SERIAL NOT NULL, 
	control_id VARCHAR(64) NOT NULL, 
	source_code VARCHAR(64) NOT NULL, 
	title VARCHAR(255) NOT NULL, 
	category VARCHAR(64), 
	requirement TEXT NOT NULL, 
	origin_clause VARCHAR(255), 
	origin_excerpt TEXT, 
	severity VARCHAR(16) NOT NULL, 
	verdict VARCHAR(16) NOT NULL, 
	verdict_reason TEXT, 
	evidence JSONB, 
	owner VARCHAR(128), 
	assets_in_scope INTEGER, 
	assets_compliant INTEGER, 
	last_assessed_at TIMESTAMP WITH TIME ZONE, 
	next_review_at TIMESTAMP WITH TIME ZONE, 
	engine VARCHAR(32), 
	automation VARCHAR(16), 
	evidence_sources JSONB, 
	agent_results JSONB, 
	coverage_gaps JSONB, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (control_id), 
	FOREIGN KEY(source_code) REFERENCES regulatory_sources (code) ON DELETE CASCADE
);

-- table device_configs
CREATE TABLE IF NOT EXISTS device_configs (
	id SERIAL NOT NULL, 
	device_id INTEGER NOT NULL, 
	taken_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	size_bytes INTEGER NOT NULL, 
	config_text TEXT NOT NULL, 
	trigger VARCHAR(16) NOT NULL, 
	taken_by VARCHAR(255), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_device_config_hash UNIQUE (device_id, sha256), 
	FOREIGN KEY(device_id) REFERENCES network_devices (id) ON DELETE CASCADE
);

-- table device_metrics
CREATE TABLE IF NOT EXISTS device_metrics (
	id BIGSERIAL NOT NULL, 
	device_id INTEGER NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	reachable BOOLEAN NOT NULL, 
	latency_ms FLOAT, 
	cpu_percent FLOAT, 
	memory_percent FLOAT, 
	uptime_seconds BIGINT, 
	if_up INTEGER, 
	if_down INTEGER, 
	interfaces JSONB, 
	PRIMARY KEY (id), 
	FOREIGN KEY(device_id) REFERENCES network_devices (id) ON DELETE CASCADE
);

-- table patch_status
CREATE TABLE IF NOT EXISTS patch_status (
	id SERIAL NOT NULL, 
	asset_id INTEGER NOT NULL, 
	component_type VARCHAR(16) NOT NULL, 
	family VARCHAR(64) NOT NULL, 
	installed_version VARCHAR(64), 
	current_version VARCHAR(64), 
	previous_version VARCHAR(64), 
	level VARCHAR(16) NOT NULL, 
	compliant BOOLEAN NOT NULL, 
	end_of_support BOOLEAN NOT NULL, 
	eos_date TIMESTAMP WITH TIME ZONE, 
	exception_reason TEXT, 
	exception_until TIMESTAMP WITH TIME ZONE, 
	sla_due TIMESTAMP WITH TIME ZONE, 
	sla_breached BOOLEAN NOT NULL, 
	last_checked TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_patch_asset_component UNIQUE (asset_id, component_type, family), 
	FOREIGN KEY(asset_id) REFERENCES assets (id) ON DELETE CASCADE
);

-- table scheduled_report_runs
CREATE TABLE IF NOT EXISTS scheduled_report_runs (
	id SERIAL NOT NULL, 
	schedule_id INTEGER NOT NULL, 
	trigger VARCHAR(16) NOT NULL, 
	started_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	status VARCHAR(16) NOT NULL, 
	error TEXT, 
	deliveries JSONB, 
	file_name VARCHAR(255), 
	file_size INTEGER, 
	file_data BYTEA, 
	triggered_by VARCHAR(255), 
	PRIMARY KEY (id), 
	FOREIGN KEY(schedule_id) REFERENCES scheduled_reports (id) ON DELETE CASCADE
);

-- table compliance_deviations
CREATE TABLE IF NOT EXISTS compliance_deviations (
	id SERIAL NOT NULL, 
	deviation_key VARCHAR(255) NOT NULL, 
	control_id VARCHAR(64) NOT NULL, 
	asset_id INTEGER, 
	severity VARCHAR(16) NOT NULL, 
	state VARCHAR(16) NOT NULL, 
	change VARCHAR(16), 
	run_id INTEGER, 
	first_seen_run_id INTEGER, 
	opened_at TIMESTAMP WITH TIME ZONE, 
	closed_at TIMESTAMP WITH TIME ZONE, 
	reopened_count INTEGER NOT NULL, 
	detail TEXT, 
	routed_to JSONB, 
	acknowledged_by VARCHAR(255), 
	acknowledged_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	FOREIGN KEY(control_id) REFERENCES compliance_controls (control_id) ON DELETE CASCADE, 
	FOREIGN KEY(asset_id) REFERENCES assets (id) ON DELETE SET NULL, 
	FOREIGN KEY(run_id) REFERENCES compliance_report_runs (id) ON DELETE SET NULL
);



-- every model column as ADD COLUMN IF NOT EXISTS: no-op where present, fills gaps from any older version
ALTER TABLE "acme_challenges" ADD COLUMN IF NOT EXISTS "key_authorization" TEXT;
ALTER TABLE "acme_challenges" ADD COLUMN IF NOT EXISTS "domain" VARCHAR(255);
ALTER TABLE "acme_challenges" ADD COLUMN IF NOT EXISTS "cert_id" INTEGER;
ALTER TABLE "acme_challenges" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "token_hash" VARCHAR(64);
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "group_name" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "used_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "used_from_ip" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "revoked" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "agent_groups" ADD COLUMN IF NOT EXISTS "group_name" VARCHAR;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "os_family" VARCHAR(16);
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "collected_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "received_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR(32);
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "posture" JSONB;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "errors" JSONB;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "mac_address" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "host_name" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "main_ip" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "all_ips" JSONB;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "os" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "release" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "version" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "machine_architecture" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "status" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "group_id" INTEGER;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "is_active" BOOLEAN DEFAULT false;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITHOUT TIME ZONE;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "deactivated_at" TIMESTAMP WITHOUT TIME ZONE;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "last_seen_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "mode" VARCHAR(16) DEFAULT 'observe' NOT NULL;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "overrides" JSONB;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "allowed_processes" JSONB;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "notes" TEXT;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "version" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "applied_version" INTEGER;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "applied_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "applied_detail" JSONB;
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "ai_agent_policies" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR(255);
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "process_executable" VARCHAR(1024);
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(255);
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "provider_name" VARCHAR(120);
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "remote_host" VARCHAR(255);
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "remote_ip" VARCHAR(64);
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "remote_port" INTEGER;
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR(16) DEFAULT 'blocked' NOT NULL;
ALTER TABLE "ai_block_events" ADD COLUMN IF NOT EXISTS "policy_version" INTEGER;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR(255) DEFAULT 'unknown' NOT NULL;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "process_executable" VARCHAR(1024);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(255);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "provider_name" VARCHAR(120);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "category" VARCHAR(40);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "remote_host" VARCHAR(255);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "remote_ip" VARCHAR(64);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "remote_port" INTEGER;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "direction" VARCHAR(16) DEFAULT 'outbound';
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "hits" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "bytes_out" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "bytes_in" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "sanctioned" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'new' NOT NULL;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "matched_by" VARCHAR(16);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "match_detail" VARCHAR(255);
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ai_flows" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ai_provider_ips" ADD COLUMN IF NOT EXISTS "provider_name" VARCHAR(120);
ALTER TABLE "ai_provider_ips" ADD COLUMN IF NOT EXISTS "domain" VARCHAR(255);
ALTER TABLE "ai_provider_ips" ADD COLUMN IF NOT EXISTS "ip" VARCHAR(64);
ALTER TABLE "ai_provider_ips" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ai_provider_ips" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "vendor" VARCHAR(120);
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "category" VARCHAR(40) DEFAULT 'llm_api' NOT NULL;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "domains" JSONB;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "ip_prefixes" JSONB;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "process_hints" JSONB;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "ports" JSONB;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "sanctioned" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "policy" VARCHAR(16) DEFAULT 'monitor' NOT NULL;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "notes" TEXT;
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "ai_providers" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "name" VARCHAR(128);
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_severity" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_change" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_source" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_category" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "channels" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "escalate_after_minutes" INTEGER;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(16);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR(255);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "session_id" VARCHAR(64);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(128);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "client_addr" VARCHAR(128);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "client_port" INTEGER;
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "program" VARCHAR(255);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "state" VARCHAR(64);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "wait_class" VARCHAR(64);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "wait_event" VARCHAR(255);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "elapsed_ms" FLOAT;
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "digest" VARCHAR(64);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "statement" TEXT;
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "blocked_by" VARCHAR(255);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "db_name" VARCHAR(128);
ALTER TABLE "apm_db_live" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(16);
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR(255);
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "interval_s" FLOAT;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "digest" VARCHAR(64);
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "statement" TEXT;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "db_name" VARCHAR(128);
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(128);
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "calls" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "total_ms" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "mean_ms" FLOAT;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "max_ms" FLOAT;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "rows" BIGINT;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "extra" JSONB;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "findings" JSONB;
ALTER TABLE "apm_db_statements" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "gateway_id" INTEGER;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "gateway_name" VARCHAR(120);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "request_id" VARCHAR(64);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "host" VARCHAR(255);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "client_ip" VARCHAR(64);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "country" VARCHAR(8);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "method" VARCHAR(12);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "path" VARCHAR(512);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "status" INTEGER;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "rt_ms" FLOAT;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "uct_ms" FLOAT;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "uht_ms" FLOAT;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "urt_ms" FLOAT;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "upstream_addr" VARCHAR(128);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "tls" VARCHAR(16);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "bytes" BIGINT;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "user_agent" VARCHAR(300);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "waf_verdict" VARCHAR(16);
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "waf_rules" JSONB;
ALTER TABLE "apm_gateway_requests" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_ip_geo" ADD COLUMN IF NOT EXISTS "country" VARCHAR(8);
ALTER TABLE "apm_ip_geo" ADD COLUMN IF NOT EXISTS "city" VARCHAR(128);
ALTER TABLE "apm_ip_geo" ADD COLUMN IF NOT EXISTS "source" VARCHAR(16);
ALTER TABLE "apm_ip_geo" ADD COLUMN IF NOT EXISTS "resolved_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(16);
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR(255);
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "plan_key" VARCHAR(64);
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "digest" VARCHAR(64);
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "statement" TEXT;
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "plan" JSONB;
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "requested_by" VARCHAR(255);
ALTER TABLE "apm_plans" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "request_id" VARCHAR(64);
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "component" VARCHAR(8);
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "source" VARCHAR(512);
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "line" TEXT;
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "rule_id" VARCHAR(16);
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16);
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "extra" JSONB;
ALTER TABLE "apm_request_evidence" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "site" VARCHAR(255);
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "path_pattern" VARCHAR(255);
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR(255);
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "threshold_ms" FLOAT;
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "target_pct" FLOAT DEFAULT 99.0 NOT NULL;
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "window_days" INTEGER DEFAULT 30 NOT NULL;
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "apm_slos" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(8);
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(16);
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "name" VARCHAR(512);
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "site" VARCHAR(255);
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16);
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "hint" TEXT;
ALTER TABLE "apm_sources" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_transactions" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "apm_transactions" ADD COLUMN IF NOT EXISTS "site" VARCHAR(255);
ALTER TABLE "apm_transactions" ADD COLUMN IF NOT EXISTS "method" VARCHAR(12);
ALTER TABLE "apm_transactions" ADD COLUMN IF NOT EXISTS "pattern" VARCHAR(255);
ALTER TABLE "apm_transactions" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "apm_transactions" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "agent_ip" VARCHAR(64);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "server" VARCHAR(16);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "site" VARCHAR(255);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "log_path" VARCHAR(512);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "request_id" VARCHAR(64);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "client_ip" VARCHAR(64);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "method" VARCHAR(12);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "path" VARCHAR(512);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "status" INTEGER;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "bytes" BIGINT;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "user_agent" VARCHAR(300);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "rt_ms" FLOAT;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "urt_ms" FLOAT;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "uct_ms" FLOAT;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "uht_ms" FLOAT;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "upstream_addr" VARCHAR(128);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "upstream_status" VARCHAR(32);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "tls" VARCHAR(16);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "sample_reason" VARCHAR(16);
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "weight" FLOAT DEFAULT 1.0 NOT NULL;
ALTER TABLE "apm_web_requests" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "server" VARCHAR(16);
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "site" VARCHAR(255);
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "method" VARCHAR(12);
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "route" VARCHAR(200);
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "count" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "errors_5xx" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "errors_4xx" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "rt_n" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "rt_sum" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "rt_max" FLOAT;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "rt_p50" FLOAT;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "rt_p95" FLOAT;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "up_n" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "up_sum" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "up_max" FLOAT;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "up_p50" FLOAT;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "up_p95" FLOAT;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "uct_n" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "uct_sum" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "bytes" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "hist" JSONB;
ALTER TABLE "apm_web_rollups" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "category" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "server" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "backend" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "detected" BOOLEAN;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "running" BOOLEAN;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "exe_path" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "auth_method" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "inspect_error" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "system_resources" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "app_host" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "app_port" INTEGER;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "app_version" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "server_state" VARCHAR;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "heap_pct" FLOAT;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "heap_used" BIGINT;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "gc_time_ms" BIGINT;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "thread_count" INTEGER;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "datasource_wait_total" BIGINT;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "deployments_ok" INTEGER;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "deployments_total" INTEGER;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "uptime_ms" BIGINT;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "connectivity_version" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "jvm" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "threads" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "thread_pools" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "datasources" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "deployments" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "appserver_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "asset_key" VARCHAR(128);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "display_name" VARCHAR(255);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "asset_class" VARCHAR(64);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "environment" VARCHAR(32);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "owner" VARCHAR(128);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "location" VARCHAR(128);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "criticality" VARCHAR(16);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "os_family" VARCHAR(64);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "os_version" VARCHAR(64);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "managed" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "discovered_via" VARCHAR(64);
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "actor_id" INTEGER;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "actor_email" VARCHAR;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "actor_role" VARCHAR;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "target_type" VARCHAR;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "target_id" VARCHAR;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR DEFAULT 'success' NOT NULL;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "source_ip" VARCHAR;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "user_agent" VARCHAR;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "username" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "user_terminal" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "user_session_id" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "auth_method" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "auth_source_ip" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "auth_source_port" INTEGER;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "auth_failure_reason" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "auth_sudo_command" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "auth_pam_module" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "auth_session_type" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "mitre_tactic" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "mitre_technique" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "auth_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "ip" VARCHAR(64);
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "reason" TEXT;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "source" VARCHAR(16) DEFAULT 'manual' NOT NULL;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "active" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "hits" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "released_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "released_by" VARCHAR(255);
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "direction" VARCHAR(8) DEFAULT 'both' NOT NULL;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "scope" VARCHAR(8) DEFAULT 'all' NOT NULL;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "scope_groups" JSONB;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "scope_agents" JSONB;
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "blocked_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "cpu_percent" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "cpu_count" INTEGER;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "cpu_per_core" JSONB;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "memory_percent" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "memory_used_mb" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "memory_total_mb" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "memory_available_mb" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "swap_percent" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_percent" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_used_gb" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_total_gb" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_free_gb" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_percent_max" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_partitions" JSONB;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "bandwidth_mbps" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "bytes_sent_total" BIGINT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "bytes_recv_total" BIGINT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "active_connections" INTEGER;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "connections_by_protocol" JSONB;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_read_mbps" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_write_bytes_total" BIGINT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "disk_read_bytes_total" BIGINT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "top_cpu_process" JSONB;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "top_memory_process" JSONB;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_cpu_percent" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_rss_mb" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_num_threads" INTEGER;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_open_files" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "label" VARCHAR(100);
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "channel_type" VARCHAR(20);
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "identifier" VARCHAR(255);
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "is_verified" BOOLEAN DEFAULT false;
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "is_active" BOOLEAN DEFAULT true;
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITHOUT TIME ZONE;
ALTER TABLE "channel_accounts" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITHOUT TIME ZONE;
ALTER TABLE "communication_channels" ADD COLUMN IF NOT EXISTS "name" VARCHAR;
ALTER TABLE "communication_channels" ADD COLUMN IF NOT EXISTS "type" VARCHAR;
ALTER TABLE "communication_channels" ADD COLUMN IF NOT EXISTS "value" VARCHAR;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "control_id" VARCHAR(64);
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "statement" TEXT;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "evidence_date" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "valid_until" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "file_name" VARCHAR(255);
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "file_type" VARCHAR(128);
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "file_size" INTEGER;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "file_sha256" VARCHAR(64);
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "file_data" BYTEA;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "attested_by" VARCHAR(255);
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "attested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "revoked_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_attestations" ADD COLUMN IF NOT EXISTS "revoked_by" VARCHAR(255);
ALTER TABLE "compliance_report_runs" ADD COLUMN IF NOT EXISTS "run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_report_runs" ADD COLUMN IF NOT EXISTS "trigger" VARCHAR(32);
ALTER TABLE "compliance_report_runs" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "compliance_report_runs" ADD COLUMN IF NOT EXISTS "duration_ms" INTEGER;
ALTER TABLE "compliance_report_runs" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'ok' NOT NULL;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(32);
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "host" VARCHAR(255) DEFAULT '127.0.0.1' NOT NULL;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "port" INTEGER;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(255);
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "password_enc" TEXT;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR(255);
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "dbname" VARCHAR(255);
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "is_active" BOOLEAN DEFAULT true;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITHOUT TIME ZONE DEFAULT now();
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITHOUT TIME ZONE DEFAULT now();
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "rule_id" VARCHAR(64);
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "category" VARCHAR(32);
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "severity" INTEGER DEFAULT 3 NOT NULL;
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "params" JSONB;
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "technique" VARCHAR(32);
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "detection_rules" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "dns_observations" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "dns_observations" ADD COLUMN IF NOT EXISTS "hostname" VARCHAR(255);
ALTER TABLE "dns_observations" ADD COLUMN IF NOT EXISTS "ip" VARCHAR(64);
ALTER TABLE "dns_observations" ADD COLUMN IF NOT EXISTS "source" VARCHAR(16);
ALTER TABLE "dns_observations" ADD COLUMN IF NOT EXISTS "hits" BIGINT DEFAULT 1 NOT NULL;
ALTER TABLE "dns_observations" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "dns_observations" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "name" VARCHAR(128);
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "config" JSONB;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "secret_enc" TEXT;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "poll_seconds" INTEGER DEFAULT 120 NOT NULL;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "state" JSONB;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'never' NOT NULL;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "last_poll_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "last_success_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "last_error_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "messages_seen" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "mailboxes" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "list_type" VARCHAR(8);
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(8);
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "value" VARCHAR(320);
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "note" TEXT;
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "hits" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "last_hit_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "email_list_entries" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "received_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "connector_id" INTEGER;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "connector_kind" VARCHAR(16);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "source" VARCHAR(16);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "mailbox" VARCHAR(320);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "provider_id" VARCHAR(512);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "internet_message_id" VARCHAR(998);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "queue_id" VARCHAR(64);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "direction" VARCHAR(16);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "sender" VARCHAR(320);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "sender_name" VARCHAR(320);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "sender_domain" VARCHAR(255);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "reply_to" VARCHAR(320);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "return_path" VARCHAR(320);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "recipients" JSONB;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "recipient_count" INTEGER;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "subject" TEXT;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "snippet" TEXT;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "body_text" TEXT;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "headers" JSONB;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "auth" JSONB;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "urls" JSONB;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "attachments" JSONB;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "client_ip" VARCHAR(64);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "client_hostname" VARCHAR(255);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "helo" VARCHAR(255);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "size_bytes" BIGINT;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "delay_seconds" VARCHAR(64);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "status" VARCHAR(32);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "status_detail" TEXT;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "verdict" VARCHAR(16) DEFAULT 'clean' NOT NULL;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "score" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "reasons" JSONB;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "flags" JSONB;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "action" VARCHAR(16);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "action_status" VARCHAR(16);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "action_detail" TEXT;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "folder" VARCHAR(255);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "quarantine_state" VARCHAR(16) DEFAULT 'none' NOT NULL;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "handled_by" VARCHAR(255);
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "handled_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_messages" ADD COLUMN IF NOT EXISTS "alerts" JSONB;
ALTER TABLE "email_policy" ADD COLUMN IF NOT EXISTS "rules" JSONB;
ALTER TABLE "email_policy" ADD COLUMN IF NOT EXISTS "org_domains" JSONB;
ALTER TABLE "email_policy" ADD COLUMN IF NOT EXISTS "options" JSONB;
ALTER TABLE "email_policy" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "email_policy" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "email_senders" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_senders" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "email_senders" ADD COLUMN IF NOT EXISTS "total" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "email_senders" ADD COLUMN IF NOT EXISTS "bad" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_path" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_name" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_extension" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_directory" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_old_path" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_old_sha256" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_size_bytes" BIGINT;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_inode" BIGINT;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_modified_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_permissions" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_owner" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_group" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_sha256" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_sha1" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "file_md5" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "user_uid" INTEGER;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "user_gid" INTEGER;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "user_effective_uid" INTEGER;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "user_effective_gid" INTEGER;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "user_home_dir" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "user_shell" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "risk_score" FLOAT;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "anomaly" BOOLEAN DEFAULT false;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "ioc_match" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "mitre_tactic" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "mitre_technique" VARCHAR;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "file_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "received_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "source_ip" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "device_name" VARCHAR(128);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "vendor" VARCHAR(32);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "facility" INTEGER;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "severity" INTEGER;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "event_type" VARCHAR(32);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR(16);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "direction" VARCHAR(16);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "protocol" VARCHAR(16);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "src_ip" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "src_port" INTEGER;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "dst_ip" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "dst_port" INTEGER;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "nat_src_ip" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "nat_dst_ip" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "src_zone" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "dst_zone" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "rule" VARCHAR(128);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "app" VARCHAR(64);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(128);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "bytes_sent" BIGINT;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "bytes_recv" BIGINT;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "threat" VARCHAR(255);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "threat_severity" VARCHAR(16);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "message_id" VARCHAR(32);
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "fields" JSONB;
ALTER TABLE "firewall_events" ADD COLUMN IF NOT EXISTS "raw" TEXT;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "server" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "backend" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "category" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "detected" BOOLEAN;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "running" BOOLEAN;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "exe_path" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "auth_method" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "inspect_error" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "system_resources" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "db_host" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "db_port" INTEGER;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "db_version" VARCHAR;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "apps_total" INTEGER;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "machines_up" INTEGER;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "machines_down" INTEGER;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "regions" INTEGER;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "connectivity_version" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "apps" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "machines" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "releases" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "volumes_ips" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "metrics_section" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "fly_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "list_hash" VARCHAR(64);
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "pushed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "applied_hash" VARCHAR(64);
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "applied_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "reported_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "backend" VARCHAR(32);
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "enforced" BOOLEAN;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "rules" INTEGER;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "warnings" JSONB;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "skipped" JSONB;
ALTER TABLE "ip_block_agent_state" ADD COLUMN IF NOT EXISTS "software" JSONB;
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "block_ip" VARCHAR(64);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "remote_ip" VARCHAR(64);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "direction" VARCHAR(8);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "attempts" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "local_port" INTEGER;
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "remote_port" INTEGER;
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "protocol" VARCHAR(8);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR(255);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "process_executable" VARCHAR(1024);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(255);
ALTER TABLE "ip_block_events" ADD COLUMN IF NOT EXISTS "backend" VARCHAR(32);
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "connectivity_version" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "database_sizes" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "active_connections" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "session_summary" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "sessions_by_user" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "idle_sessions" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "long_running_queries" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "locks_blocking" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "cache_hit_ratio" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "memory" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "resource_limits" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "top_sql_elapsed" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "top_sql_executions" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "top_segments" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "table_bloat" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "index_usage" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "dead_tuples_vacuum" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "wal_checkpoint" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "wraparound_risk" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "replication_primary" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "replication_delay" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "standby_destinations" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "alert_log_errors" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "modified_parameters" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "rman_backups" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "system_resources" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "db_host" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "db_port" INTEGER;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "db_version" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "current_database" VARCHAR;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "database_count" INTEGER;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "table_count" INTEGER;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "total_size_bytes" BIGINT;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "databases" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "mongo_db_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "basic_connectivity" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "database_size" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "active_connections" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "locks_blocking" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "replication_primary" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "replication_delay" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "cache_hit_ratio" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "dead_tuples_vacuum" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "index_usage" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "transaction_wraparound" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "wal_checkpoint" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "table_bloat" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "system_resources" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "db_host" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "db_port" INTEGER;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "db_version" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "current_database" VARCHAR;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "database_count" INTEGER;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "table_count" INTEGER;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "total_size_bytes" BIGINT;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "databases" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "name" VARCHAR(128);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "host" VARCHAR(128);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "vendor" VARCHAR(32) DEFAULT 'cisco_ios' NOT NULL;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "role" VARCHAR(32);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "site" VARCHAR(128);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "lat" VARCHAR(32);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "lng" VARCHAR(32);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_version" VARCHAR(8) DEFAULT '2c' NOT NULL;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_port" INTEGER DEFAULT 161 NOT NULL;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_community_enc" TEXT;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_user" VARCHAR(64);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_auth_key_enc" TEXT;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_priv_key_enc" TEXT;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_auth_proto" VARCHAR(16) DEFAULT 'sha';
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "snmp_priv_proto" VARCHAR(16) DEFAULT 'aes';
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "ssh_enabled" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "ssh_port" INTEGER DEFAULT 22 NOT NULL;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "ssh_user" VARCHAR(64);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "ssh_password_enc" TEXT;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'unknown' NOT NULL;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "last_polled" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "last_error" VARCHAR(255);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "sys_descr" TEXT;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "sys_name" VARCHAR(128);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "uptime_seconds" BIGINT;
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_direction" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_transport" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_protocol" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_src_ip" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_src_port" INTEGER;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_dst_ip" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_dst_port" INTEGER;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_connection_status" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_is_private_ip" BOOLEAN;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_bytes_sent" INTEGER;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_bytes_recv" INTEGER;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_dns_query" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "network_dns_response" JSONB;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "process_ppid" INTEGER;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "process_executable" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "process_command_line" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "process_user" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "risk_score" FLOAT;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "anomaly" BOOLEAN DEFAULT false;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "ioc_match" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "mitre_tactic" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "mitre_technique" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "sessions_current" INTEGER;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "sessions_active" INTEGER;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "sessions_blocked" INTEGER;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "is_cdb" BOOLEAN;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "uptime_seconds" BIGINT;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "database_role" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "open_mode" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "cache_hit_pct" FLOAT;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "library_hit_pct" FLOAT;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "dict_hit_pct" FLOAT;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "connectivity_version" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "database_sizes" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "active_connections" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "session_summary" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "sessions_by_user" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "idle_sessions" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "long_running_queries" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "locks_blocking" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "cache_hit_ratio" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "memory" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "resource_limits" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "top_sql_elapsed" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "top_sql_executions" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "top_segments" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "table_bloat" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "index_usage" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "dead_tuples_vacuum" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "wal_checkpoint" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "replication_primary" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "replication_delay" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "standby_destinations" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "alert_log_errors" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "modified_parameters" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "rman_backups" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "fast_recovery_area" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "top_temp_sessions" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "redo_log_switches" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "archive_log_daily" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "datafiles_offline" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "failed_scheduler_jobs" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "user_accounts" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "wait_events" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "long_operations" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "invalid_objects" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "workload_counters" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "sql_patches" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "key_parameters" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "db_host" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "db_port" INTEGER;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "db_version" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "current_database" VARCHAR;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "database_count" INTEGER;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "table_count" INTEGER;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "total_size_bytes" BIGINT;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "databases" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "basic_connectivity" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "database_size" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "active_connections" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "locks_blocking" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "replication_primary" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "replication_delay" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "cache_hit_ratio" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "dead_tuples_vacuum" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "index_usage" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "transaction_wraparound" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "wal_checkpoint" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "table_bloat" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "system_resources" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "db_host" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "db_port" INTEGER;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "db_version" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "current_database" VARCHAR;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "database_count" INTEGER;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "table_count" INTEGER;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "total_size_bytes" BIGINT;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "databases" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_ppid" INTEGER;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_executable" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_command_line" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_working_dir" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_start_time" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_user" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_cpu_percent" FLOAT;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_memory_rss_mb" FLOAT;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "process_sha256" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "risk_score" FLOAT;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "anomaly" BOOLEAN DEFAULT false;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "ioc_match" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "mitre_tactic" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "mitre_technique" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "uptime_seconds" BIGINT;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "connected_clients" INTEGER;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "used_memory_bytes" BIGINT;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "hit_ratio_pct" FLOAT;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "role" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "connected_slaves" INTEGER;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "connectivity_version" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "database_sizes" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "active_connections" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "long_running_queries" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "locks_blocking" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "replication_primary" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "replication_delay" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "cache_hit_ratio" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "dead_tuples_vacuum" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "index_usage" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "wraparound_risk" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "wal_checkpoint" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "table_bloat" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "system_resources" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "db_host" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "db_port" INTEGER;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "db_version" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "current_database" VARCHAR;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "database_count" INTEGER;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "table_count" INTEGER;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "total_size_bytes" BIGINT;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "databases" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "redis_db_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "code" VARCHAR(64);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(32);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "issuer" VARCHAR(128);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "version" VARCHAR(64);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "effective_from" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "source_url" VARCHAR(1024);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "document_name" VARCHAR(255);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "document_sha256" VARCHAR(64);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "last_sync_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "sync_status" VARCHAR(32);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "sync_detail" VARCHAR(255);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "controls_total" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "uploaded_by" VARCHAR(255);
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "regulatory_sources" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "report_branding" ADD COLUMN IF NOT EXISTS "company_name" VARCHAR(160) DEFAULT 'allatone' NOT NULL;
ALTER TABLE "report_branding" ADD COLUMN IF NOT EXISTS "logo_png" BYTEA;
ALTER TABLE "report_branding" ADD COLUMN IF NOT EXISTS "logo_sha256" VARCHAR(64);
ALTER TABLE "report_branding" ADD COLUMN IF NOT EXISTS "logo_width" INTEGER;
ALTER TABLE "report_branding" ADD COLUMN IF NOT EXISTS "logo_height" INTEGER;
ALTER TABLE "report_branding" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "report_branding" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "auto_block_bots" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "bot_threshold" INTEGER DEFAULT 20 NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "window_minutes" INTEGER DEFAULT 60 NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "raise_alert" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "name" VARCHAR(128);
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "report_type" VARCHAR(32) DEFAULT 'compliance' NOT NULL;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "cadence" VARCHAR(16);
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "cron" VARCHAR(64);
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "timezone" VARCHAR(64) DEFAULT 'Asia/Kolkata' NOT NULL;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "format" VARCHAR(16) DEFAULT 'pdf' NOT NULL;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "recipients" JSONB;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "channels" JSONB;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "filters" JSONB;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "last_run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "last_status" VARCHAR(16);
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "last_error" VARCHAR(255);
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "next_run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "run_time" VARCHAR(5);
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "day_of_week" INTEGER;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "day_of_month" INTEGER;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "channel_ids" JSONB;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "sender_account_id" INTEGER;
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "category" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "rule_id" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "severity" INTEGER;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "agent_ip" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "entity" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "event_count" BIGINT;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "detail" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "technique" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "phase" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "status" VARCHAR;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "services_credentials" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "services_credentials" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "services_credentials" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "services_credentials" ADD COLUMN IF NOT EXISTS "username" VARCHAR;
ALTER TABLE "services_credentials" ADD COLUMN IF NOT EXISTS "password" VARCHAR;
ALTER TABLE "services_credentials" ADD COLUMN IF NOT EXISTS "is_enable" BOOLEAN DEFAULT false;
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "rule_id" BIGINT;
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR(32);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR(255);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "process_executable" VARCHAR(1024);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "process_sha256" VARCHAR(64);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(255);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "remote_ip" VARCHAR(64);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "remote_port" INTEGER;
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "direction" VARCHAR(8);
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "attempts" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "software_block_events" ADD COLUMN IF NOT EXISTS "detail" TEXT;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "sha256" VARCHAR(64);
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "path" VARCHAR(1024);
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "block_network" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "net_direction" VARCHAR(8) DEFAULT 'both' NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "net_target" VARCHAR(8) DEFAULT 'all' NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "net_ips" JSONB;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "net_label" VARCHAR(255);
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "block_run" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "block_by_name" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "remove_exec_bit" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "allow_critical" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "scope" VARCHAR(8) DEFAULT 'all' NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "scope_groups" JSONB;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "scope_agents" JSONB;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "reason" TEXT;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "active" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "released_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "released_by" VARCHAR(255);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "name" VARCHAR(128);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "vendor" VARCHAR(32);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "ip" VARCHAR(64);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "site" VARCHAR(128);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "lat" VARCHAR(32);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "lng" VARCHAR(32);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'pending' NOT NULL;
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "events_total" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "parse_errors" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "notes" TEXT;
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "timezone" VARCHAR(64);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "rejected" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_device_path" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_mountpoint" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_fstype" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_mount_options" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_label" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_vendor" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_model" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_serial_number" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_size_bytes" BIGINT;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_used_bytes" BIGINT;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "usb_transfer_delta_bytes" BIGINT;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "file_path" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "file_name" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "file_directory" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "risk_score" FLOAT;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "anomaly" BOOLEAN DEFAULT false;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "ioc_match" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "mitre_tactic" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "mitre_technique" VARCHAR;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "usb_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "user_dashboards" ADD COLUMN IF NOT EXISTS "user_id" INTEGER;
ALTER TABLE "user_dashboards" ADD COLUMN IF NOT EXISTS "board" VARCHAR(64) DEFAULT 'home' NOT NULL;
ALTER TABLE "user_dashboards" ADD COLUMN IF NOT EXISTS "layout" JSONB;
ALTER TABLE "user_dashboards" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "name" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "email" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "password" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "role" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "two_fa_enabled" BOOLEAN DEFAULT false;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "two_fa_secret" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "is_active" BOOLEAN DEFAULT true;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "timezone" VARCHAR(64);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "scan_id" BIGINT;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "target_id" INTEGER;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "fkey" VARCHAR(64);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "check_id" VARCHAR(64);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "title" VARCHAR(300);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(12);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "owasp" VARCHAR(8);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "confidence" VARCHAR(12) DEFAULT 'confirmed' NOT NULL;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "location" VARCHAR(1024);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "evidence" JSONB;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "impact" TEXT;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "remediation" TEXT;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "snippets" JSONB;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "references" JSONB;
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "change" VARCHAR(12);
ALTER TABLE "vapt_findings" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "target_id" INTEGER;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "base_url" VARCHAR(512);
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "hostname" VARCHAR(255);
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'queued' NOT NULL;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "partial" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "progress" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "step" VARCHAR(160);
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "options" JSONB;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "authorisation" JSONB;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "resolved_ips" JSONB;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "requested_by" VARCHAR(255);
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "requested_by_id" INTEGER;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "previous_scan_id" BIGINT;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "risk_score" INTEGER;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "risk_rating" VARCHAR(16);
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "counts" JSONB;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vapt_scans" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "base_url" VARCHAR(512);
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "hostname" VARCHAR(255);
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "label" VARCHAR(160);
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "auth_method" VARCHAR(16) DEFAULT 'none' NOT NULL;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "authorised" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "authorised_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "auth_expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "verify_token" VARCHAR(64);
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "waf_site_id" INTEGER;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "waf_host_id" INTEGER;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "last_scan_id" BIGINT;
ALTER TABLE "vapt_targets" ADD COLUMN IF NOT EXISTS "last_scan_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "target_id" INTEGER;
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "method" VARCHAR(16);
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16);
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "detail" TEXT;
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "authoriser_name" VARCHAR(200);
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "reference" VARCHAR(200);
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "authorised_on" DATE;
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "valid_until" DATE;
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "scope_note" TEXT;
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "recorded_by" VARCHAR(255);
ALTER TABLE "vapt_verifications" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "source" VARCHAR(16);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'pending' NOT NULL;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "domains" JSONB;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "cert_pem" TEXT;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "chain_pem" TEXT;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "key_enc" TEXT;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "issuer" VARCHAR(255);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "subject" VARCHAR(255);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "serial" VARCHAR(80);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "fingerprint_sha256" VARCHAR(95);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "key_type" VARCHAR(24);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "not_before" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "not_after" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "auto_renew" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "acme_directory" VARCHAR(255);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "acme_email" VARCHAR(255);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "acme_challenge" VARCHAR(8);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "acme_account_key_enc" TEXT;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "acme_account_url" VARCHAR(255);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "acme_order_url" VARCHAR(255);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "dns_records" JSONB;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "last_attempt_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "renewed_from_id" INTEGER;
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_certificates" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "provider_id" INTEGER;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "zone" VARCHAR(255);
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "changes" JSONB;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'applied' NOT NULL;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "applied_by" VARCHAR(255);
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "applied_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "reverted_by" VARCHAR(255);
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "reverted_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "credential_hint" VARCHAR(32);
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "options" JSONB;
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "zones" JSONB;
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "last_test_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_dns_providers" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "hostname" VARCHAR(255);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "rule_kind" VARCHAR(24);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "rule_name" VARCHAR(160);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR(16);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "src_ip" VARCHAR(64);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "src_country" VARCHAR(8);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "method" VARCHAR(12);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "path" VARCHAR(1024);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "user_agent" VARCHAR(512);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "status_code" INTEGER;
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(12) DEFAULT 'medium';
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "detail" TEXT;
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "mode" VARCHAR(16) DEFAULT 'active_passive' NOT NULL;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "virtual_ip" VARCHAR(64);
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "site_ids" JSONB;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "gateway_id" INTEGER;
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "gateway_name" VARCHAR(120);
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16) DEFAULT 'nginx' NOT NULL;
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "level" VARCHAR(8) DEFAULT 'error' NOT NULL;
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "message" TEXT;
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "count" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "waf_gateway_logs" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "token_sha256" VARCHAR(64);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "token_hint" VARCHAR(12);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'pending' NOT NULL;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "applied_version" VARCHAR(32);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "served_version" VARCHAR(32);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "remote_ip" VARCHAR(64);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "public_ips" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "nginx_version" VARCHAR(64);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "geoip" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "events_received" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "stats" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "group_id" INTEGER;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR(32);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "served_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "applied_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "last_sync_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "last_sync_result" VARCHAR(24);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "sync_failures" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "last_error_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "geo" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "node" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "logs_received" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "bundle_warnings" JSONB;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "record_type" VARCHAR(8) DEFAULT 'A' NOT NULL;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "content" VARCHAR(255);
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "origin_port" INTEGER;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "origin_scheme" VARCHAR(8) DEFAULT 'http' NOT NULL;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "proxied" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "ttl" VARCHAR(12) DEFAULT 'auto' NOT NULL;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "comment" TEXT;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "dns_status" VARCHAR(24);
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "dns_answer" JSONB;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "dns_checked_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "extra_values" JSONB;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "cert_id" INTEGER;
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_hosts" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "name" VARCHAR(80);
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "servers" JSONB;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "lb_method" VARCHAR(16) DEFAULT 'round_robin' NOT NULL;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "host_header" VARCHAR(16) DEFAULT 'client' NOT NULL;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "host_header_value" VARCHAR(255);
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "verify_origin_cert" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "sni_name" VARCHAR(255);
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "health_path" VARCHAR(255);
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "max_fails" INTEGER DEFAULT 3 NOT NULL;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "fail_timeout_s" INTEGER DEFAULT 30 NOT NULL;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "connect_timeout_s" INTEGER DEFAULT 5 NOT NULL;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "read_timeout_s" INTEGER DEFAULT 60 NOT NULL;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "match_type" VARCHAR(16) DEFAULT 'wildcard' NOT NULL;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "request_url" VARCHAR(1024);
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "conditions" JSONB;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "joiner" VARCHAR(4) DEFAULT 'and' NOT NULL;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "target_url" VARCHAR(2048);
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "status_code" INTEGER DEFAULT 301 NOT NULL;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "preserve_query" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "status" VARCHAR(12) DEFAULT 'draft' NOT NULL;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "position" INTEGER DEFAULT 100 NOT NULL;
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_redirects" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "position" INTEGER DEFAULT 100 NOT NULL;
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "match" JSONB;
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "action" VARCHAR(16) DEFAULT 'forward' NOT NULL;
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "pool_id" INTEGER;
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "options" JSONB;
ALTER TABLE "waf_routes" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(24);
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "action" VARCHAR(16) DEFAULT 'alert' NOT NULL;
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "config" JSONB;
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "position" INTEGER DEFAULT 100 NOT NULL;
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_rules" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "hostname" VARCHAR(255);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "upstream" VARCHAR(255);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "mode" VARCHAR(16) DEFAULT 'monitor' NOT NULL;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "tls" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "owner" VARCHAR(120);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "notes" TEXT;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "gateway_id" INTEGER;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "hostname" VARCHAR(255);
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "requests" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "blocked" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "monitored" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "rate_limited" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "bots_good" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "bots_automation" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "s2xx" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "s3xx" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "s4xx" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "s5xx" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "bytes_in" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "bytes_out" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "rt_n" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "rt_sum" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "rt_max" FLOAT;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "up_n" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "up_sum" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "up_max" FLOAT;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "hist" JSONB;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "up_hist" JSONB;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "top_paths" JSONB;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "top_countries" JSONB;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "top_status" JSONB;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "url" TEXT;
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "host" VARCHAR(255);
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "method" VARCHAR(12);
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "verdict" VARCHAR(16);
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "score" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "categories" JSONB;
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "findings" JSONB;
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "matched_site" VARCHAR(255);
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "simulated_action" VARCHAR(16);
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "checked_by" VARCHAR(255);
ALTER TABLE "waf_url_checks" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "server" VARCHAR(32);
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR(255);
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "host" VARCHAR(255) DEFAULT '127.0.0.1' NOT NULL;
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "port" INTEGER;
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "status_url" VARCHAR(1024);
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "access_log" VARCHAR(1024);
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "error_log" VARCHAR(1024);
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "tls_hosts" TEXT;
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "user_name" VARCHAR(255);
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "password_enc" TEXT;
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "is_active" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITHOUT TIME ZONE DEFAULT now();
ALTER TABLE "web_inspect_config" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITHOUT TIME ZONE DEFAULT now();
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "engine" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "server" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "category" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "collector" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "notes" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "inspected" BOOLEAN;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "health_status" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "detected" BOOLEAN;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "running" BOOLEAN;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "exe_path" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "auth_method" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "inspect_error" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "system_resources" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "target_name" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "db_host" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "db_port" INTEGER;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "db_version" VARCHAR;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "active_connections" INTEGER;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "requests_total" BIGINT;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "req_per_sec" FLOAT;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "busy_workers" INTEGER;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "idle_workers" INTEGER;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "uptime_seconds" BIGINT;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "error_rate_pct" FLOAT;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "config_ok" BOOLEAN;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "connectivity_version" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "live_status" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "vhosts_tls" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "access_log" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "error_log" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "health_summary" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "issues" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "details" JSONB;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "web_server_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "control_id" VARCHAR(64);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "source_code" VARCHAR(64);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "title" VARCHAR(255);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "category" VARCHAR(64);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "requirement" TEXT;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "origin_clause" VARCHAR(255);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "origin_excerpt" TEXT;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16) DEFAULT 'medium' NOT NULL;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "verdict" VARCHAR(16) DEFAULT 'not_assessed' NOT NULL;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "verdict_reason" TEXT;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "evidence" JSONB;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "owner" VARCHAR(128);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "assets_in_scope" INTEGER;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "assets_compliant" INTEGER;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "last_assessed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "next_review_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(32);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "automation" VARCHAR(16);
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "evidence_sources" JSONB;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "agent_results" JSONB;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "coverage_gaps" JSONB;
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "compliance_controls" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "device_configs" ADD COLUMN IF NOT EXISTS "device_id" INTEGER;
ALTER TABLE "device_configs" ADD COLUMN IF NOT EXISTS "taken_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "device_configs" ADD COLUMN IF NOT EXISTS "sha256" VARCHAR(64);
ALTER TABLE "device_configs" ADD COLUMN IF NOT EXISTS "size_bytes" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "device_configs" ADD COLUMN IF NOT EXISTS "config_text" TEXT;
ALTER TABLE "device_configs" ADD COLUMN IF NOT EXISTS "trigger" VARCHAR(16) DEFAULT 'scheduled' NOT NULL;
ALTER TABLE "device_configs" ADD COLUMN IF NOT EXISTS "taken_by" VARCHAR(255);
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "device_id" INTEGER;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "reachable" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "latency_ms" FLOAT;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "cpu_percent" FLOAT;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "memory_percent" FLOAT;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "uptime_seconds" BIGINT;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "if_up" INTEGER;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "if_down" INTEGER;
ALTER TABLE "device_metrics" ADD COLUMN IF NOT EXISTS "interfaces" JSONB;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "asset_id" INTEGER;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "component_type" VARCHAR(16);
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "family" VARCHAR(64);
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "installed_version" VARCHAR(64);
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "current_version" VARCHAR(64);
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "previous_version" VARCHAR(64);
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "level" VARCHAR(16);
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "compliant" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "end_of_support" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "eos_date" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "exception_reason" TEXT;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "exception_until" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "sla_due" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "sla_breached" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "patch_status" ADD COLUMN IF NOT EXISTS "last_checked" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "schedule_id" INTEGER;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "trigger" VARCHAR(16) DEFAULT 'scheduled' NOT NULL;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'running' NOT NULL;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "deliveries" JSONB;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "file_name" VARCHAR(255);
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "file_size" INTEGER;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "file_data" BYTEA;
ALTER TABLE "scheduled_report_runs" ADD COLUMN IF NOT EXISTS "triggered_by" VARCHAR(255);
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "deviation_key" VARCHAR(255);
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "control_id" VARCHAR(64);
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "asset_id" INTEGER;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16) DEFAULT 'medium' NOT NULL;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'open' NOT NULL;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "change" VARCHAR(16);
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "run_id" INTEGER;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "first_seen_run_id" INTEGER;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "opened_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "closed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "reopened_count" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "detail" TEXT;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "routed_to" JSONB;
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "acknowledged_by" VARCHAR(255);
ALTER TABLE "compliance_deviations" ADD COLUMN IF NOT EXISTS "acknowledged_at" TIMESTAMP WITH TIME ZONE;

-- indexes (after the column additions)
CREATE INDEX IF NOT EXISTS ix_acme_challenges_cert_id ON acme_challenges (cert_id);
CREATE UNIQUE INDEX IF NOT EXISTS ix_agent_enrollments_token_hash ON agent_enrollments (token_hash);
CREATE INDEX IF NOT EXISTS ix_agent_enrollments_agent_name ON agent_enrollments (agent_name);
CREATE INDEX IF NOT EXISTS ix_agents_status ON agents (status);
CREATE INDEX IF NOT EXISTS ix_ai_block_events_agent_name ON ai_block_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_ai_block_events_timestamp ON ai_block_events (timestamp);
CREATE INDEX IF NOT EXISTS ix_ai_block_events_provider_name ON ai_block_events (provider_name);
CREATE INDEX IF NOT EXISTS ix_ai_flows_provider_name ON ai_flows (provider_name);
CREATE INDEX IF NOT EXISTS ix_ai_flows_status ON ai_flows (status);
CREATE INDEX IF NOT EXISTS ix_ai_flows_last_seen ON ai_flows (last_seen);
CREATE INDEX IF NOT EXISTS ix_ai_flows_agent_name ON ai_flows (agent_name);
CREATE INDEX IF NOT EXISTS ix_ai_provider_ips_ip ON ai_provider_ips (ip);
CREATE INDEX IF NOT EXISTS ix_ai_provider_ips_last_seen ON ai_provider_ips (last_seen);
CREATE INDEX IF NOT EXISTS ix_ai_provider_ips_provider_name ON ai_provider_ips (provider_name);
CREATE INDEX IF NOT EXISTS ix_apm_db_live_ts ON apm_db_live (timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_db_live_svc_ts ON apm_db_live (agent_name, service_name, timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_db_stmt_ts ON apm_db_statements (timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_db_stmt_svc_ts ON apm_db_statements (agent_name, service_name, timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_db_stmt_digest ON apm_db_statements (digest);
CREATE INDEX IF NOT EXISTS ix_apm_gw_req_ts ON apm_gateway_requests (timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_gw_req_rid ON apm_gateway_requests (request_id);
CREATE INDEX IF NOT EXISTS ix_apm_gw_req_ip_ts ON apm_gateway_requests (client_ip, timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_plans_created_at ON apm_plans (created_at);
CREATE INDEX IF NOT EXISTS ix_apm_plans_plan_key ON apm_plans (plan_key);
CREATE INDEX IF NOT EXISTS ix_apm_evidence_rid ON apm_request_evidence (request_id);
CREATE INDEX IF NOT EXISTS ix_apm_evidence_ts ON apm_request_evidence (ts);
CREATE INDEX IF NOT EXISTS ix_apm_evidence_agent_comp_ts ON apm_request_evidence (agent_name, component, ts);
CREATE INDEX IF NOT EXISTS ix_apm_web_req_ip_ts ON apm_web_requests (client_ip, timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_web_req_ts ON apm_web_requests (timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_web_req_agent_ts ON apm_web_requests (agent_name, timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_web_req_rid ON apm_web_requests (request_id);
CREATE INDEX IF NOT EXISTS ix_apm_web_roll_ts ON apm_web_rollups (timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_web_roll_agent_ts ON apm_web_rollups (agent_name, timestamp);
CREATE INDEX IF NOT EXISTS ix_apm_web_roll_site_ts ON apm_web_rollups (site, timestamp);
CREATE INDEX IF NOT EXISTS ix_appserver_events_server ON appserver_events (server);
CREATE INDEX IF NOT EXISTS ix_appserver_events_service_name ON appserver_events (service_name);
CREATE INDEX IF NOT EXISTS ix_appserver_events_agent_name ON appserver_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_appserver_events_server_state ON appserver_events (server_state);
CREATE INDEX IF NOT EXISTS ix_appserver_events_severity ON appserver_events (severity);
CREATE INDEX IF NOT EXISTS ix_appserver_events_id ON appserver_events (id);
CREATE INDEX IF NOT EXISTS ix_appserver_events_target_name ON appserver_events (target_name);
CREATE INDEX IF NOT EXISTS ix_appserver_events_backend ON appserver_events (backend);
CREATE INDEX IF NOT EXISTS ix_appserver_events_health_status ON appserver_events (health_status);
CREATE INDEX IF NOT EXISTS ix_assets_agent_name ON assets (agent_name);
CREATE INDEX IF NOT EXISTS ix_assets_owner ON assets (owner);
CREATE INDEX IF NOT EXISTS ix_assets_asset_class ON assets (asset_class);
CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON audit_logs (created_at);
CREATE INDEX IF NOT EXISTS ix_audit_logs_actor_id ON audit_logs (actor_id);
CREATE INDEX IF NOT EXISTS ix_audit_logs_actor_email ON audit_logs (actor_email);
CREATE INDEX IF NOT EXISTS ix_audit_logs_target_id ON audit_logs (target_id);
CREATE INDEX IF NOT EXISTS ix_audit_logs_action ON audit_logs (action);
CREATE INDEX IF NOT EXISTS ix_auth_events_id ON auth_events (id);
CREATE INDEX IF NOT EXISTS ix_auth_events_agent_name ON auth_events (agent_name);
CREATE UNIQUE INDEX IF NOT EXISTS ix_blocked_ips_ip ON blocked_ips (ip);
CREATE INDEX IF NOT EXISTS ix_blocked_ips_active ON blocked_ips (active);
CREATE INDEX IF NOT EXISTS ix_capacity_monitoring_events_agent_name ON capacity_monitoring_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_capacity_monitoring_events_id ON capacity_monitoring_events (id);
CREATE INDEX IF NOT EXISTS ix_channel_accounts_channel_type ON channel_accounts (channel_type);
CREATE INDEX IF NOT EXISTS ix_compliance_attestations_control_id ON compliance_attestations (control_id);
CREATE INDEX IF NOT EXISTS ix_compliance_report_runs_run_at ON compliance_report_runs (run_at);
CREATE INDEX IF NOT EXISTS ix_credential_storage_engine ON credential_storage (engine);
CREATE INDEX IF NOT EXISTS ix_credential_storage_agent_name ON credential_storage (agent_name);
CREATE INDEX IF NOT EXISTS ix_dns_observations_agent_name ON dns_observations (agent_name);
CREATE INDEX IF NOT EXISTS ix_dns_observations_ip ON dns_observations (ip);
CREATE INDEX IF NOT EXISTS ix_dns_observations_last_seen ON dns_observations (last_seen);
CREATE INDEX IF NOT EXISTS ix_email_connectors_kind ON email_connectors (kind);
CREATE INDEX IF NOT EXISTS ix_email_messages_received ON email_messages (received_at);
CREATE INDEX IF NOT EXISTS ix_email_messages_connector ON email_messages (connector_id, received_at);
CREATE INDEX IF NOT EXISTS ix_email_messages_verdict_ts ON email_messages (verdict, received_at);
CREATE INDEX IF NOT EXISTS ix_email_messages_provider ON email_messages (connector_id, provider_id);
CREATE INDEX IF NOT EXISTS ix_email_messages_sender_domain ON email_messages (sender_domain);
CREATE INDEX IF NOT EXISTS ix_email_messages_queue ON email_messages (queue_id);
CREATE INDEX IF NOT EXISTS ix_email_messages_qstate ON email_messages (quarantine_state);
CREATE INDEX IF NOT EXISTS ix_file_events_agent_name ON file_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_file_events_id ON file_events (id);
CREATE INDEX IF NOT EXISTS ix_firewall_events_action ON firewall_events (action);
CREATE INDEX IF NOT EXISTS ix_firewall_events_source_ip ON firewall_events (source_ip);
CREATE INDEX IF NOT EXISTS ix_firewall_events_dst_ip ON firewall_events (dst_ip);
CREATE INDEX IF NOT EXISTS ix_firewall_events_event_type ON firewall_events (event_type);
CREATE INDEX IF NOT EXISTS ix_firewall_events_src_ip ON firewall_events (src_ip);
CREATE INDEX IF NOT EXISTS ix_firewall_events_vendor ON firewall_events (vendor);
CREATE INDEX IF NOT EXISTS ix_firewall_events_timestamp ON firewall_events (timestamp);
CREATE INDEX IF NOT EXISTS ix_fly_events_agent_name ON fly_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_fly_events_severity ON fly_events (severity);
CREATE INDEX IF NOT EXISTS ix_fly_events_target_name ON fly_events (target_name);
CREATE INDEX IF NOT EXISTS ix_fly_events_id ON fly_events (id);
CREATE INDEX IF NOT EXISTS ix_fly_events_health_status ON fly_events (health_status);
CREATE INDEX IF NOT EXISTS ix_fly_events_backend ON fly_events (backend);
CREATE UNIQUE INDEX IF NOT EXISTS ix_ip_block_agent_state_agent_name ON ip_block_agent_state (agent_name);
CREATE INDEX IF NOT EXISTS ix_ip_block_events_timestamp ON ip_block_events (timestamp);
CREATE INDEX IF NOT EXISTS ix_ip_block_events_block_ip ON ip_block_events (block_ip);
CREATE INDEX IF NOT EXISTS ix_ip_block_events_agent_name ON ip_block_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_ip_block_events_remote_ip ON ip_block_events (remote_ip);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_target_name ON mongo_db_events (target_name);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_service_name ON mongo_db_events (service_name);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_id ON mongo_db_events (id);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_health_status ON mongo_db_events (health_status);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_agent_name ON mongo_db_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_severity ON mongo_db_events (severity);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_severity ON mysql_db_events (severity);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_target_name ON mysql_db_events (target_name);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_service_name ON mysql_db_events (service_name);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_id ON mysql_db_events (id);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_health_status ON mysql_db_events (health_status);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_agent_name ON mysql_db_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_network_events_id ON network_events (id);
CREATE INDEX IF NOT EXISTS ix_network_events_agent_name ON network_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_agent_name ON oracle_db_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_health_status ON oracle_db_events (health_status);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_severity ON oracle_db_events (severity);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_service_name ON oracle_db_events (service_name);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_target_name ON oracle_db_events (target_name);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_id ON oracle_db_events (id);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_service_name ON postgres_db_events (service_name);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_id ON postgres_db_events (id);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_health_status ON postgres_db_events (health_status);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_severity ON postgres_db_events (severity);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_target_name ON postgres_db_events (target_name);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_agent_name ON postgres_db_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_process_events_id ON process_events (id);
CREATE INDEX IF NOT EXISTS ix_process_events_agent_name ON process_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_severity ON redis_db_events (severity);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_target_name ON redis_db_events (target_name);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_id ON redis_db_events (id);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_service_name ON redis_db_events (service_name);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_agent_name ON redis_db_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_health_status ON redis_db_events (health_status);
CREATE INDEX IF NOT EXISTS ix_regulatory_sources_kind ON regulatory_sources (kind);
CREATE INDEX IF NOT EXISTS ix_software_block_events_agent_name ON software_block_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_software_block_events_timestamp ON software_block_events (timestamp);
CREATE INDEX IF NOT EXISTS ix_software_block_events_rule_id ON software_block_events (rule_id);
CREATE INDEX IF NOT EXISTS ix_software_blocks_active ON software_blocks (active);
CREATE INDEX IF NOT EXISTS ix_software_blocks_sha256 ON software_blocks (sha256);
CREATE UNIQUE INDEX IF NOT EXISTS ix_syslog_sources_ip ON syslog_sources (ip);
CREATE INDEX IF NOT EXISTS ix_syslog_sources_vendor ON syslog_sources (vendor);
CREATE INDEX IF NOT EXISTS ix_usb_events_id ON usb_events (id);
CREATE INDEX IF NOT EXISTS ix_usb_events_agent_name ON usb_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_user_dashboards_user_id ON user_dashboards (user_id);
CREATE INDEX IF NOT EXISTS ix_vapt_findings_scan_id ON vapt_findings (scan_id);
CREATE INDEX IF NOT EXISTS ix_vapt_findings_target_id ON vapt_findings (target_id);
CREATE INDEX IF NOT EXISTS ix_vapt_findings_fkey ON vapt_findings (fkey);
CREATE INDEX IF NOT EXISTS ix_vapt_scans_status ON vapt_scans (status);
CREATE INDEX IF NOT EXISTS ix_vapt_scans_created_at ON vapt_scans (created_at);
CREATE INDEX IF NOT EXISTS ix_vapt_scans_target_id ON vapt_scans (target_id);
CREATE INDEX IF NOT EXISTS ix_vapt_targets_hostname ON vapt_targets (hostname);
CREATE INDEX IF NOT EXISTS ix_vapt_verifications_target_id ON vapt_verifications (target_id);
CREATE INDEX IF NOT EXISTS ix_waf_certificates_site_id ON waf_certificates (site_id);
CREATE INDEX IF NOT EXISTS ix_waf_certificates_status ON waf_certificates (status);
CREATE INDEX IF NOT EXISTS ix_waf_certificates_not_after ON waf_certificates (not_after);
CREATE INDEX IF NOT EXISTS ix_waf_dns_changes_provider_id ON waf_dns_changes (provider_id);
CREATE INDEX IF NOT EXISTS ix_waf_events_site_id ON waf_events (site_id);
CREATE INDEX IF NOT EXISTS ix_waf_events_timestamp ON waf_events (timestamp);
CREATE INDEX IF NOT EXISTS ix_waf_events_rule_kind ON waf_events (rule_kind);
CREATE INDEX IF NOT EXISTS ix_waf_events_src_ip ON waf_events (src_ip);
CREATE INDEX IF NOT EXISTS ix_waf_gw_logs_gw_ts ON waf_gateway_logs (gateway_id, ts);
CREATE INDEX IF NOT EXISTS ix_waf_gw_logs_ts ON waf_gateway_logs (ts);
CREATE INDEX IF NOT EXISTS ix_waf_gateways_group_id ON waf_gateways (group_id);
CREATE INDEX IF NOT EXISTS ix_waf_hosts_site_id ON waf_hosts (site_id);
CREATE INDEX IF NOT EXISTS ix_waf_pools_site_id ON waf_pools (site_id);
CREATE INDEX IF NOT EXISTS ix_waf_redirects_site_id ON waf_redirects (site_id);
CREATE INDEX IF NOT EXISTS ix_waf_routes_site_id ON waf_routes (site_id);
CREATE INDEX IF NOT EXISTS ix_waf_rules_site_id ON waf_rules (site_id);
CREATE INDEX IF NOT EXISTS ix_waf_traffic_site_ts ON waf_traffic_rollups (site_id, timestamp);
CREATE INDEX IF NOT EXISTS ix_waf_traffic_gw_site_ts ON waf_traffic_rollups (gateway_id, site_id, timestamp);
CREATE INDEX IF NOT EXISTS ix_waf_traffic_ts ON waf_traffic_rollups (timestamp);
CREATE INDEX IF NOT EXISTS ix_waf_url_checks_timestamp ON waf_url_checks (timestamp);
CREATE INDEX IF NOT EXISTS ix_waf_url_checks_verdict ON waf_url_checks (verdict);
CREATE INDEX IF NOT EXISTS ix_waf_url_checks_host ON waf_url_checks (host);
CREATE INDEX IF NOT EXISTS ix_web_inspect_config_server ON web_inspect_config (server);
CREATE INDEX IF NOT EXISTS ix_web_inspect_config_agent_name ON web_inspect_config (agent_name);
CREATE INDEX IF NOT EXISTS ix_web_server_events_severity ON web_server_events (severity);
CREATE INDEX IF NOT EXISTS ix_web_server_events_service_name ON web_server_events (service_name);
CREATE INDEX IF NOT EXISTS ix_web_server_events_id ON web_server_events (id);
CREATE INDEX IF NOT EXISTS ix_web_server_events_health_status ON web_server_events (health_status);
CREATE INDEX IF NOT EXISTS ix_web_server_events_server ON web_server_events (server);
CREATE INDEX IF NOT EXISTS ix_web_server_events_target_name ON web_server_events (target_name);
CREATE INDEX IF NOT EXISTS ix_web_server_events_agent_name ON web_server_events (agent_name);
CREATE INDEX IF NOT EXISTS ix_compliance_controls_engine ON compliance_controls (engine);
CREATE INDEX IF NOT EXISTS ix_compliance_controls_category ON compliance_controls (category);
CREATE INDEX IF NOT EXISTS ix_compliance_controls_verdict ON compliance_controls (verdict);
CREATE INDEX IF NOT EXISTS ix_compliance_controls_source_code ON compliance_controls (source_code);
CREATE INDEX IF NOT EXISTS ix_device_configs_device_id ON device_configs (device_id);
CREATE INDEX IF NOT EXISTS ix_device_configs_taken_at ON device_configs (taken_at);
CREATE INDEX IF NOT EXISTS ix_device_metrics_timestamp ON device_metrics (timestamp);
CREATE INDEX IF NOT EXISTS ix_device_metrics_device_id ON device_metrics (device_id);
CREATE INDEX IF NOT EXISTS ix_patch_status_asset_id ON patch_status (asset_id);
CREATE INDEX IF NOT EXISTS ix_patch_status_level ON patch_status (level);
CREATE INDEX IF NOT EXISTS ix_patch_status_component_type ON patch_status (component_type);
CREATE INDEX IF NOT EXISTS ix_patch_status_family ON patch_status (family);
CREATE INDEX IF NOT EXISTS ix_scheduled_report_runs_started_at ON scheduled_report_runs (started_at);
CREATE INDEX IF NOT EXISTS ix_scheduled_report_runs_schedule_id ON scheduled_report_runs (schedule_id);
CREATE INDEX IF NOT EXISTS ix_compliance_deviations_control_id ON compliance_deviations (control_id);
CREATE INDEX IF NOT EXISTS ix_compliance_deviations_run_id ON compliance_deviations (run_id);
CREATE INDEX IF NOT EXISTS ix_compliance_deviations_severity ON compliance_deviations (severity);
CREATE INDEX IF NOT EXISTS ix_compliance_deviations_change ON compliance_deviations (change);
CREATE INDEX IF NOT EXISTS ix_compliance_deviations_deviation_key ON compliance_deviations (deviation_key);
CREATE INDEX IF NOT EXISTS ix_compliance_deviations_state ON compliance_deviations (state);

-- TimescaleDB (skipped automatically when the extension is not installed)
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
    PERFORM create_hypertable('auth_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('file_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('network_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('process_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('usb_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('email_messages', 'received_at', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('firewall_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('device_metrics', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('capacity_monitoring_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('postgres_db_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('mysql_db_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('oracle_db_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('redis_db_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('mongo_db_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('web_server_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('fly_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('appserver_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('apm_web_requests', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('apm_web_rollups', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('apm_gateway_requests', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('apm_db_statements', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('apm_db_live', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('apm_request_evidence', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('waf_traffic_rollups', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('waf_gateway_logs', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
  END IF;
END $$;

COMMIT;
