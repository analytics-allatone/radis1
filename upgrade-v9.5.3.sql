-- GuardLynx schema upgrade to v9.5.3 — generated 2026-11-10 14:07 UTC
-- Additive only: creates missing tables/indexes/columns. Never drops or rewrites data. Safe to run twice.
-- Apply as the application's database user:  psql -U sentinel -d x95 -f upgrade-v9.5.3.sql

BEGIN;

-- 187 table(s) to create, 3070 column(s) to add (full schema)

-- table acme_challenges
CREATE TABLE IF NOT EXISTS acme_challenges (
	token VARCHAR(255) NOT NULL, 
	key_authorization TEXT NOT NULL, 
	domain VARCHAR(255), 
	cert_id INTEGER, 
	expires_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (token)
);

-- table ad_events
CREATE TABLE IF NOT EXISTS ad_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	agent_ip VARCHAR(64), 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	event_id INTEGER NOT NULL, 
	identity_category VARCHAR(16) NOT NULL, 
	action VARCHAR(64) NOT NULL, 
	outcome VARCHAR(16) NOT NULL, 
	severity VARCHAR(16) NOT NULL, 
	description TEXT, 
	record_number BIGINT, 
	computer VARCHAR(255), 
	domain VARCHAR(255), 
	subject_user VARCHAR(255), 
	subject_sid VARCHAR(128), 
	subject_domain VARCHAR(255), 
	target_user VARCHAR(512), 
	target_sid VARCHAR(128), 
	target_domain VARCHAR(255), 
	target_group VARCHAR(255), 
	target_object TEXT, 
	source_ip VARCHAR(64), 
	privileged BOOLEAN, 
	detail JSONB NOT NULL, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table ad_inventory
CREATE TABLE IF NOT EXISTS ad_inventory (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	domain VARCHAR(255), 
	role VARCHAR(32), 
	collected_on VARCHAR(255), 
	taken_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	source VARCHAR(32), 
	summary JSONB NOT NULL, 
	errors JSONB NOT NULL, 
	diff JSONB NOT NULL, 
	objects_count INTEGER NOT NULL, 
	duration_ms INTEGER, 
	agent_version VARCHAR(32), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table ad_objects_snapshot
CREATE TABLE IF NOT EXISTS ad_objects_snapshot (
	id BIGSERIAL NOT NULL, 
	inventory_id BIGINT NOT NULL, 
	domain VARCHAR(255), 
	kind VARCHAR(16) NOT NULL, 
	name VARCHAR(512), 
	sid VARCHAR(128), 
	guid VARCHAR(64), 
	attributes JSONB NOT NULL, 
	findings JSONB NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table agent_download_tokens
CREATE TABLE IF NOT EXISTS agent_download_tokens (
	id SERIAL NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	release_id INTEGER NOT NULL, 
	job_id INTEGER, 
	agent_name VARCHAR(200), 
	expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	used_at TIMESTAMP WITH TIME ZONE, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (token_hash)
);

-- table agent_enrollments
CREATE TABLE IF NOT EXISTS agent_enrollments (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	token_hash VARCHAR(64) NOT NULL, 
	agent_name VARCHAR NOT NULL, 
	group_name VARCHAR, 
	created_by VARCHAR, 
	expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	used_at TIMESTAMP WITH TIME ZONE, 
	used_from_ip VARCHAR, 
	revoked BOOLEAN NOT NULL, 
	mqtt_host VARCHAR(253), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table agent_groups
CREATE TABLE IF NOT EXISTS agent_groups (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	site_id INTEGER, 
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

-- table agent_releases
CREATE TABLE IF NOT EXISTS agent_releases (
	id SERIAL NOT NULL, 
	os VARCHAR(16) NOT NULL, 
	version VARCHAR(32) NOT NULL, 
	file_name VARCHAR(255) NOT NULL, 
	path TEXT NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	size BIGINT NOT NULL, 
	min_from_version VARCHAR(32), 
	notes TEXT, 
	source VARCHAR(16) NOT NULL, 
	uploaded_by VARCHAR(255), 
	uploaded_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	is_current BOOLEAN NOT NULL, 
	PRIMARY KEY (id)
);

-- table agent_update_batches
CREATE TABLE IF NOT EXISTS agent_update_batches (
	id SERIAL NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	scope JSONB NOT NULL, 
	releases JSONB NOT NULL, 
	concurrency INTEGER NOT NULL, 
	stop_after_failures INTEGER NOT NULL, 
	start_at TIMESTAMP WITH TIME ZONE, 
	state VARCHAR(16) NOT NULL, 
	counts JSONB NOT NULL, 
	error TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	started_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table agent_update_jobs
CREATE TABLE IF NOT EXISTS agent_update_jobs (
	id SERIAL NOT NULL, 
	batch_id INTEGER NOT NULL, 
	agent_name VARCHAR(200) NOT NULL, 
	os VARCHAR(16), 
	from_version VARCHAR(32), 
	to_version VARCHAR(32), 
	release_id INTEGER, 
	state VARCHAR(16) NOT NULL, 
	steps JSONB NOT NULL, 
	error TEXT, 
	helper_log TEXT, 
	attempts INTEGER NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	sent_at TIMESTAMP WITH TIME ZONE, 
	started_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	last_event_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table agents
CREATE TABLE IF NOT EXISTS agents (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	site_id INTEGER, 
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
	agent_version VARCHAR, 
	update_report JSONB, 
	decommission JSONB, 
	k8s_cluster VARCHAR, 
	k8s_node VARCHAR, 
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
	org_id INTEGER, 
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

-- table apm_config_changes
CREATE TABLE IF NOT EXISTS apm_config_changes (
	id SERIAL NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	component VARCHAR(16) NOT NULL, 
	service_name VARCHAR(255), 
	file VARCHAR(1024), 
	backup_path VARCHAR(1024), 
	diff TEXT, 
	notes JSONB, 
	status VARCHAR(32) NOT NULL, 
	tested JSONB, 
	reloaded BOOLEAN NOT NULL, 
	restart_required BOOLEAN NOT NULL, 
	rollback_available BOOLEAN NOT NULL, 
	rolled_back_at TIMESTAMP WITH TIME ZONE, 
	rolled_back_by VARCHAR(255), 
	applied_by VARCHAR(255), 
	error TEXT, 
	result JSONB, 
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

-- table apm_forms_reports
CREATE TABLE IF NOT EXISTS apm_forms_reports (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	forms_sessions INTEGER, 
	forms_cpu_pct FLOAT, 
	forms_rss_bytes BIGINT, 
	forms_oldest_s FLOAT, 
	forms_by_user JSONB, 
	forms_runtimes JSONB, 
	reports_running INTEGER, 
	reports_queued INTEGER, 
	reports_failed INTEGER, 
	reports_finished INTEGER, 
	reports_engines INTEGER, 
	reports JSONB, 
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

-- table apm_workflow_settings
CREATE TABLE IF NOT EXISTS apm_workflow_settings (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	scope VARCHAR(255) NOT NULL, 
	label VARCHAR(160), 
	record BOOLEAN NOT NULL, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_snapshot_at TIMESTAMP WITH TIME ZONE, 
	last_error TEXT, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_apm_workflow_target UNIQUE (agent_name, scope)
);

-- table apm_workflow_snapshots
CREATE TABLE IF NOT EXISTS apm_workflow_snapshots (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	scope VARCHAR(255) NOT NULL, 
	taken_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	partial BOOLEAN NOT NULL, 
	size_bytes INTEGER NOT NULL, 
	summary JSONB, 
	graph JSONB, 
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
	org_id INTEGER, 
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

-- table av_connectors
CREATE TABLE IF NOT EXISTS av_connectors (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	vendor VARCHAR(32) NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	config JSONB NOT NULL, 
	credentials_enc TEXT, 
	credential_hint VARCHAR(32), 
	enabled BOOLEAN NOT NULL, 
	last_test TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	last_sync TIMESTAMP WITH TIME ZONE, 
	last_sync_count INTEGER NOT NULL, 
	error TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table av_detections
CREATE TABLE IF NOT EXISTS av_detections (
	id BIGSERIAL NOT NULL, 
	connector_id INTEGER NOT NULL, 
	vendor VARCHAR(32) NOT NULL, 
	vendor_id VARCHAR(255) NOT NULL, 
	host VARCHAR(255), 
	host_id VARCHAR(255), 
	agent_name VARCHAR(255), 
	"user" VARCHAR(255), 
	file TEXT, 
	hash VARCHAR(64), 
	hash_sha1 VARCHAR(40), 
	threat VARCHAR(255), 
	severity INTEGER NOT NULL, 
	action VARCHAR(64), 
	status VARCHAR(32), 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	raw JSONB NOT NULL, 
	alerted BOOLEAN NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_av_detections_connector_vendor_id UNIQUE (connector_id, vendor_id)
);

-- table av_host_map
CREATE TABLE IF NOT EXISTS av_host_map (
	id SERIAL NOT NULL, 
	connector_id INTEGER NOT NULL, 
	av_host_id VARCHAR(255) NOT NULL, 
	av_hostname VARCHAR(255), 
	agent_name VARCHAR(255) NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_av_host_map UNIQUE (connector_id, av_host_id)
);

-- table av_push_results
CREATE TABLE IF NOT EXISTS av_push_results (
	id BIGSERIAL NOT NULL, 
	connector_id INTEGER NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	value VARCHAR(2048) NOT NULL, 
	active BOOLEAN NOT NULL, 
	ok BOOLEAN, 
	error TEXT, 
	vendor_ref VARCHAR(255), 
	note TEXT, 
	pushed_at TIMESTAMP WITH TIME ZONE, 
	removed_at TIMESTAMP WITH TIME ZONE, 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_av_push_results UNIQUE (connector_id, kind, value)
);

-- table backup_destinations
CREATE TABLE IF NOT EXISTS backup_destinations (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	bucket VARCHAR(255) NOT NULL, 
	prefix VARCHAR(512), 
	region VARCHAR(64), 
	endpoint VARCHAR(512), 
	path_style BOOLEAN NOT NULL, 
	storage_class VARCHAR(40), 
	sse VARCHAR(40), 
	kms_key_id VARCHAR(512), 
	oci_namespace VARCHAR(128), 
	oci_account_id INTEGER, 
	account_name VARCHAR(128), 
	config JSONB, 
	credentials_enc TEXT, 
	credential_hint VARCHAR(160), 
	enabled BOOLEAN NOT NULL, 
	last_test_at TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	last_test_error TEXT, 
	last_test_detail JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table backup_policies
CREATE TABLE IF NOT EXISTS backup_policies (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	agent_name VARCHAR(255), 
	destination_id INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	source JSONB, 
	backup_cred_enc TEXT, 
	backup_cred_hint VARCHAR(160), 
	schedule JSONB, 
	run_window JSONB, 
	keep_last INTEGER, 
	keep_days INTEGER, 
	options JSONB, 
	encryption_keys_enc TEXT, 
	encryption_key_id VARCHAR(32), 
	next_run_at TIMESTAMP WITH TIME ZONE, 
	last_run_at TIMESTAMP WITH TIME ZONE, 
	last_run_state VARCHAR(20), 
	last_success_at TIMESTAMP WITH TIME ZONE, 
	missed_alerted_at TIMESTAMP WITH TIME ZONE, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table backup_runs
CREATE TABLE IF NOT EXISTS backup_runs (
	id SERIAL NOT NULL, 
	policy_id INTEGER NOT NULL, 
	policy_name VARCHAR(120), 
	kind VARCHAR(16), 
	agent_name VARCHAR(255), 
	destination_id INTEGER, 
	trigger VARCHAR(16) NOT NULL, 
	retry_of INTEGER, 
	state VARCHAR(20) NOT NULL, 
	started_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	size_bytes BIGINT, 
	duration_s FLOAT, 
	objects JSONB, 
	checksum VARCHAR(64), 
	encrypted BOOLEAN NOT NULL, 
	key_id VARCHAR(32), 
	artifact JSONB, 
	upload JSONB, 
	progress JSONB, 
	steps JSONB, 
	retention JSONB, 
	error TEXT, 
	last_poll_at TIMESTAMP WITH TIME ZONE, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table blocked_ips
CREATE TABLE IF NOT EXISTS blocked_ips (
	id BIGSERIAL NOT NULL, 
	org_id INTEGER, 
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
	expires_at TIMESTAMP WITH TIME ZONE, 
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
	agent_cpu_core_percent FLOAT, 
	agent_cpu_breakdown JSONB, 
	agent_throttled JSONB, 
	agent_events_per_min FLOAT, 
	agent_cpu_budget_percent FLOAT, 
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

-- table cloud_accounts
CREATE TABLE IF NOT EXISTS cloud_accounts (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	provider VARCHAR(16) NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	region VARCHAR(64) NOT NULL, 
	tenancy_ocid VARCHAR(255) NOT NULL, 
	user_ocid VARCHAR(255) NOT NULL, 
	fingerprint VARCHAR(64) NOT NULL, 
	compartment_ocid VARCHAR(255) NOT NULL, 
	key_enc TEXT NOT NULL, 
	key_hint VARCHAR(120), 
	defaults JSONB, 
	last_test_at TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	last_test_error TEXT, 
	last_test_detail JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table cloud_costs
CREATE TABLE IF NOT EXISTS cloud_costs (
	id SERIAL NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	account_id INTEGER NOT NULL, 
	day DATE NOT NULL, 
	service VARCHAR(256) NOT NULL, 
	region VARCHAR(64) NOT NULL, 
	resource_id VARCHAR(512) NOT NULL, 
	amount FLOAT NOT NULL, 
	currency VARCHAR(8), 
	estimated BOOLEAN, 
	tags JSONB, 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_cloud_costs_day UNIQUE (provider, account_id, day, service, region, resource_id)
);

-- table cloud_events
CREATE TABLE IF NOT EXISTS cloud_events (
	id BIGSERIAL NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	account_id INTEGER NOT NULL, 
	event_id VARCHAR(256), 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	actor VARCHAR(256), 
	action VARCHAR(256), 
	service VARCHAR(128), 
	resource VARCHAR(512), 
	region VARCHAR(64), 
	source_ip VARCHAR(64), 
	outcome VARCHAR(32), 
	severity INTEGER NOT NULL, 
	category VARCHAR(32), 
	mfa BOOLEAN, 
	raw JSONB, 
	PRIMARY KEY (id)
);

-- table cloud_findings
CREATE TABLE IF NOT EXISTS cloud_findings (
	id SERIAL NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	account_id INTEGER NOT NULL, 
	source VARCHAR(32) NOT NULL, 
	finding_id VARCHAR(512) NOT NULL, 
	severity VARCHAR(16), 
	severity_num INTEGER, 
	title VARCHAR(512), 
	description TEXT, 
	category VARCHAR(256), 
	resource VARCHAR(512), 
	resource_type VARCHAR(128), 
	region VARCHAR(64), 
	status VARCHAR(32), 
	first_seen TIMESTAMP WITH TIME ZONE, 
	last_seen TIMESTAMP WITH TIME ZONE, 
	alerted_at TIMESTAMP WITH TIME ZONE, 
	raw JSONB, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_cloud_findings_id UNIQUE (provider, account_id, source, finding_id)
);

-- table cloud_flow_baselines
CREATE TABLE IF NOT EXISTS cloud_flow_baselines (
	id SERIAL NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	account_id INTEGER NOT NULL, 
	src_resource VARCHAR(512) NOT NULL, 
	dst_ip VARCHAR(64) NOT NULL, 
	dst_port INTEGER NOT NULL, 
	first_seen TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	last_seen TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	bytes BIGINT NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_cloud_flow_baseline UNIQUE (provider, account_id, src_resource, dst_ip, dst_port)
);

-- table cloud_flows
CREATE TABLE IF NOT EXISTS cloud_flows (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	account_id INTEGER NOT NULL, 
	network VARCHAR(256), 
	subnet VARCHAR(256), 
	src_ip VARCHAR(64), 
	dst_ip VARCHAR(64), 
	src_port INTEGER, 
	dst_port INTEGER, 
	protocol VARCHAR(16), 
	bytes BIGINT NOT NULL, 
	packets BIGINT, 
	action VARCHAR(16), 
	src_resource VARCHAR(512), 
	dst_resource VARCHAR(512), 
	flow_class VARCHAR(24), 
	unexpected BOOLEAN NOT NULL, 
	source VARCHAR(32), 
	raw JSONB, 
	PRIMARY KEY (id)
);

-- table cloud_metrics
CREATE TABLE IF NOT EXISTS cloud_metrics (
	id SERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	account_id INTEGER NOT NULL, 
	region VARCHAR(64), 
	resource_type VARCHAR(64) NOT NULL, 
	resource_id VARCHAR(256) NOT NULL, 
	resource_name VARCHAR(256), 
	metric VARCHAR(96) NOT NULL, 
	value FLOAT NOT NULL, 
	unit VARCHAR(24), 
	dims JSONB, 
	PRIMARY KEY (id)
);

-- table cloud_mon_accounts
CREATE TABLE IF NOT EXISTS cloud_mon_accounts (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	provider VARCHAR(16) NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	credentials_enc TEXT, 
	credential_hint VARCHAR(160), 
	config JSONB, 
	regions JSONB, 
	oci_account_id INTEGER, 
	enabled BOOLEAN NOT NULL, 
	schedules JSONB, 
	budget_per_min INTEGER NOT NULL, 
	retention_days INTEGER, 
	last_sync TIMESTAMP WITH TIME ZONE, 
	last_sync_ok BOOLEAN, 
	last_error TEXT, 
	last_summary JSONB, 
	last_test_at TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	last_test_error TEXT, 
	last_test_detail JSONB, 
	state JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table cloud_resources
CREATE TABLE IF NOT EXISTS cloud_resources (
	id SERIAL NOT NULL, 
	provider VARCHAR(16) NOT NULL, 
	account_id INTEGER NOT NULL, 
	region VARCHAR(64), 
	resource_type VARCHAR(64) NOT NULL, 
	resource_id VARCHAR(512) NOT NULL, 
	name VARCHAR(256), 
	state VARCHAR(64), 
	prev_state VARCHAR(64), 
	state_changed_at TIMESTAMP WITH TIME ZONE, 
	tags JSONB, 
	attributes JSONB, 
	first_seen TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	last_seen TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	gone_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_cloud_resources_id UNIQUE (provider, account_id, resource_id)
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

-- table container_events
CREATE TABLE IF NOT EXISTS container_events (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	container_id VARCHAR(64) NOT NULL, 
	name VARCHAR(255), 
	kind VARCHAR(32) NOT NULL, 
	detail JSONB, 
	actor VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table container_hosts
CREATE TABLE IF NOT EXISTS container_hosts (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	runtimes JSONB, 
	absent JSONB, 
	k8s_cluster VARCHAR(128), 
	k8s_node VARCHAR(255), 
	k8s JSONB, 
	agent_container VARCHAR(64), 
	containers_total INTEGER, 
	containers_running INTEGER, 
	inventory_at TIMESTAMP WITH TIME ZONE, 
	stats_at TIMESTAMP WITH TIME ZONE, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table container_stats
CREATE TABLE IF NOT EXISTS container_stats (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	container_id VARCHAR(64) NOT NULL, 
	cpu_percent FLOAT, 
	mem_bytes BIGINT, 
	mem_limit BIGINT, 
	rx_bytes BIGINT, 
	tx_bytes BIGINT, 
	rx_rate FLOAT, 
	tx_rate FLOAT, 
	pids INTEGER, 
	PRIMARY KEY (id)
);

-- table containers
CREATE TABLE IF NOT EXISTS containers (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	runtime VARCHAR(32) NOT NULL, 
	container_id VARCHAR(64) NOT NULL, 
	name VARCHAR(255), 
	image VARCHAR(512), 
	image_id VARCHAR(160), 
	image_digest VARCHAR(160), 
	state VARCHAR(32), 
	status_text VARCHAR(255), 
	started_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	created TIMESTAMP WITH TIME ZONE, 
	exit_code INTEGER, 
	oom_killed BOOLEAN, 
	reason VARCHAR(300), 
	restart_count INTEGER, 
	privileged BOOLEAN, 
	labels JSONB, 
	ports JSONB, 
	mounts JSONB, 
	networks JSONB, 
	ips JSONB, 
	network_mode VARCHAR(128), 
	command VARCHAR(500), 
	actions JSONB, 
	endpoint VARCHAR(255), 
	k8s_cluster VARCHAR(128), 
	k8s_namespace VARCHAR(255), 
	k8s_pod VARCHAR(255), 
	k8s_container VARCHAR(255), 
	k8s_pod_uid VARCHAR(64), 
	k8s JSONB, 
	pid INTEGER, 
	cpu_percent FLOAT, 
	mem_bytes BIGINT, 
	mem_limit BIGINT, 
	rx_rate FLOAT, 
	tx_rate FLOAT, 
	stats_at TIMESTAMP WITH TIME ZONE, 
	first_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	gone_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_containers_agent_cid UNIQUE (agent_name, container_id)
);

-- table credential_storage
CREATE TABLE IF NOT EXISTS credential_storage (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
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
	extra JSONB, 
	secrets_enc TEXT, 
	last_test JSONB, 
	updated_by VARCHAR(255), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_cred_agent_engine_host_service UNIQUE (agent_name, engine, host, service_name)
);

-- table dashboard_homes
CREATE TABLE IF NOT EXISTS dashboard_homes (
	id SERIAL NOT NULL, 
	user_email VARCHAR(255) NOT NULL, 
	dashboard_id INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (user_email)
);

-- table dashboard_versions
CREATE TABLE IF NOT EXISTS dashboard_versions (
	id SERIAL NOT NULL, 
	dashboard_id INTEGER NOT NULL, 
	version INTEGER NOT NULL, 
	snapshot JSONB NOT NULL, 
	message VARCHAR(255), 
	saved_by VARCHAR(255), 
	saved_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_dashboard_version UNIQUE (dashboard_id, version)
);

-- table dashboards
CREATE TABLE IF NOT EXISTS dashboards (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(160) NOT NULL, 
	description TEXT, 
	owner VARCHAR(255) NOT NULL, 
	shared BOOLEAN NOT NULL, 
	layout JSONB, 
	panels JSONB, 
	variables JSONB, 
	refresh VARCHAR(8) NOT NULL, 
	time_range JSONB, 
	tags JSONB, 
	starter VARCHAR(32), 
	version INTEGER NOT NULL, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table db_index_builds
CREATE TABLE IF NOT EXISTS db_index_builds (
	id BIGSERIAL NOT NULL, 
	index_name VARCHAR(128) NOT NULL, 
	table_name VARCHAR(128) NOT NULL, 
	state VARCHAR(16) NOT NULL, 
	method VARCHAR(32), 
	rows_estimate BIGINT, 
	started_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	seconds FLOAT, 
	error TEXT, 
	started_by VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table db_replication_pairs
CREATE TABLE IF NOT EXISTS db_replication_pairs (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(160) NOT NULL, 
	engine VARCHAR(16) NOT NULL, 
	primary_agent VARCHAR(255) NOT NULL, 
	primary_service VARCHAR(255) NOT NULL, 
	standby_agent VARCHAR(255) NOT NULL, 
	standby_service VARCHAR(255) NOT NULL, 
	lag_warn_s FLOAT NOT NULL, 
	lag_crit_s FLOAT NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	notes TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_db_replication_pair_name UNIQUE (name)
);

-- table db_replication_samples
CREATE TABLE IF NOT EXISTS db_replication_samples (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	engine VARCHAR(16), 
	service_name VARCHAR(255) NOT NULL, 
	role VARCHAR(16), 
	health VARCHAR(16), 
	apply_lag_s FLOAT, 
	transport_lag_s FLOAT, 
	lag_bytes FLOAT, 
	gap BOOLEAN, 
	apply_running BOOLEAN, 
	transport_running BOOLEAN, 
	switchover_status VARCHAR(64), 
	errors JSONB, 
	detail JSONB, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table desktop_inventory_state
CREATE TABLE IF NOT EXISTS desktop_inventory_state (
	agent_name VARCHAR(255) NOT NULL, 
	software_collected_at TIMESTAMP WITH TIME ZONE, 
	software_count INTEGER, 
	software_os VARCHAR(16), 
	software_error TEXT, 
	software_error_at TIMESTAMP WITH TIME ZONE, 
	software_requested_by VARCHAR(255), 
	PRIMARY KEY (agent_name)
);

-- table desktop_software
CREATE TABLE IF NOT EXISTS desktop_software (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	name VARCHAR(300) NOT NULL, 
	version VARCHAR(128), 
	publisher VARCHAR(255), 
	install_location VARCHAR(1024), 
	install_date VARCHAR(32), 
	arch VARCHAR(32), 
	source VARCHAR(32), 
	executables JSONB, 
	collected_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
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
	org_id INTEGER, 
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

-- table entra_audit
CREATE TABLE IF NOT EXISTS entra_audit (
	id BIGSERIAL NOT NULL, 
	connector_id INTEGER NOT NULL, 
	graph_id VARCHAR(64) NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	activity VARCHAR(255), 
	category VARCHAR(64), 
	result VARCHAR(32), 
	initiated_by VARCHAR(255), 
	targets JSONB NOT NULL, 
	service VARCHAR(64), 
	raw JSONB NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_entra_audit UNIQUE (connector_id, graph_id, ts)
);

-- table entra_connectors
CREATE TABLE IF NOT EXISTS entra_connectors (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(120) NOT NULL, 
	tenant_id VARCHAR(128) NOT NULL, 
	tenant_domain VARCHAR(255), 
	config JSONB NOT NULL, 
	credentials_enc TEXT, 
	credential_hint VARCHAR(32), 
	enabled BOOLEAN NOT NULL, 
	last_test TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	last_test_detail JSONB, 
	last_sync TIMESTAMP WITH TIME ZONE, 
	last_sync_count INTEGER NOT NULL, 
	error TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table entra_inventory
CREATE TABLE IF NOT EXISTS entra_inventory (
	id BIGSERIAL NOT NULL, 
	connector_id INTEGER NOT NULL, 
	taken_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	summary JSONB NOT NULL, 
	roles JSONB NOT NULL, 
	risky_users JSONB NOT NULL, 
	risk_detections JSONB NOT NULL, 
	ca_policies JSONB NOT NULL, 
	errors JSONB NOT NULL, 
	diff JSONB NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table entra_signins
CREATE TABLE IF NOT EXISTS entra_signins (
	id BIGSERIAL NOT NULL, 
	connector_id INTEGER NOT NULL, 
	graph_id VARCHAR(64) NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	user_principal_name VARCHAR(255), 
	user_display_name VARCHAR(255), 
	user_id VARCHAR(64), 
	app VARCHAR(255), 
	client_app VARCHAR(64), 
	ip VARCHAR(64), 
	city VARCHAR(128), 
	country VARCHAR(16), 
	status_code INTEGER, 
	failure_reason TEXT, 
	success BOOLEAN NOT NULL, 
	interactive BOOLEAN, 
	risk_level VARCHAR(16), 
	risk_state VARCHAR(32), 
	risk_events JSONB NOT NULL, 
	conditional_access VARCHAR(32), 
	legacy_auth BOOLEAN NOT NULL, 
	raw JSONB NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_entra_signins UNIQUE (connector_id, graph_id, ts)
);

-- table event_allowlist
CREATE TABLE IF NOT EXISTS event_allowlist (
	id SERIAL NOT NULL, 
	name VARCHAR(255) NOT NULL, 
	reason TEXT, 
	owner VARCHAR(255), 
	kind VARCHAR(16) NOT NULL, 
	action VARCHAR(8) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	expires_at TIMESTAMP WITH TIME ZONE, 
	scope VARCHAR(8) NOT NULL, 
	scope_groups JSONB NOT NULL, 
	scope_sites JSONB NOT NULL, 
	scope_agents JSONB NOT NULL, 
	matchers JSONB NOT NULL, 
	hits_total BIGINT NOT NULL, 
	hits_24h BIGINT NOT NULL, 
	last_hit_at TIMESTAMP WITH TIME ZONE, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table event_allowlist_hits
CREATE TABLE IF NOT EXISTS event_allowlist_hits (
	id BIGSERIAL NOT NULL, 
	entry_id INTEGER NOT NULL, 
	hour TIMESTAMP WITH TIME ZONE NOT NULL, 
	count BIGINT NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_event_allowlist_hits_entry_hour UNIQUE (entry_id, hour)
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

-- table install_addresses
CREATE TABLE IF NOT EXISTS install_addresses (
	id SERIAL NOT NULL, 
	value VARCHAR(253) NOT NULL, 
	label VARCHAR(120), 
	is_default BOOLEAN NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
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

-- table k8s_clusters
CREATE TABLE IF NOT EXISTS k8s_clusters (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(40) NOT NULL, 
	mode VARCHAR(8) NOT NULL, 
	auth_kind VARCHAR(16), 
	api_server VARCHAR(512), 
	kube_context VARCHAR(255), 
	credentials_enc TEXT, 
	credential_hint VARCHAR(200), 
	verify_tls BOOLEAN NOT NULL, 
	proxy_url VARCHAR(512), 
	namespaces JSONB, 
	enabled BOOLEAN NOT NULL, 
	server_version VARCHAR(64), 
	last_sync TIMESTAMP WITH TIME ZONE, 
	last_sync_ok BOOLEAN, 
	last_error TEXT, 
	last_ok_at TIMESTAMP WITH TIME ZONE, 
	last_summary JSONB, 
	last_test_at TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	last_test_error TEXT, 
	last_test_detail JSONB, 
	state JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table k8s_events
CREATE TABLE IF NOT EXISTS k8s_events (
	id BIGSERIAL NOT NULL, 
	cluster_id INTEGER NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	first_ts TIMESTAMP WITH TIME ZONE, 
	uid VARCHAR(64), 
	count INTEGER NOT NULL, 
	type VARCHAR(16), 
	reason VARCHAR(128), 
	message TEXT, 
	namespace VARCHAR(253), 
	kind VARCHAR(40), 
	name VARCHAR(253), 
	source VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table k8s_metrics
CREATE TABLE IF NOT EXISTS k8s_metrics (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	cluster_id INTEGER NOT NULL, 
	scope VARCHAR(16) NOT NULL, 
	namespace VARCHAR(253), 
	name VARCHAR(253), 
	container VARCHAR(253), 
	metric VARCHAR(48) NOT NULL, 
	value FLOAT NOT NULL, 
	PRIMARY KEY (id)
);

-- table k8s_node_enrollments
CREATE TABLE IF NOT EXISTS k8s_node_enrollments (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	cluster VARCHAR(128) NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	token_enc TEXT, 
	token_hashes JSONB, 
	group_name VARCHAR(255), 
	mqtt_host VARCHAR(253), 
	server_url VARCHAR(512), 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	rotated_at TIMESTAMP WITH TIME ZONE, 
	revoked BOOLEAN NOT NULL, 
	uses INTEGER NOT NULL, 
	last_used_at TIMESTAMP WITH TIME ZONE, 
	last_node VARCHAR(255), 
	nodes JSONB, 
	PRIMARY KEY (id), 
	UNIQUE (token_hash)
);

-- table k8s_objects
CREATE TABLE IF NOT EXISTS k8s_objects (
	id BIGSERIAL NOT NULL, 
	cluster_id INTEGER NOT NULL, 
	kind VARCHAR(40) NOT NULL, 
	namespace VARCHAR(253), 
	name VARCHAR(253) NOT NULL, 
	uid VARCHAR(64) NOT NULL, 
	resource_version VARCHAR(32), 
	summary JSONB, 
	labels JSONB, 
	owner_kind VARCHAR(40), 
	owner_name VARCHAR(253), 
	created TIMESTAMP WITH TIME ZONE, 
	first_seen TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	last_seen TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	deleted_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_k8s_objects_uid UNIQUE (cluster_id, kind, uid)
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
	replication JSONB, 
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
	org_id INTEGER, 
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
	container_id VARCHAR(64), 
	container_name VARCHAR, 
	k8s_namespace VARCHAR, 
	k8s_pod VARCHAR, 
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
	replication JSONB, 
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

-- table org_sites
CREATE TABLE IF NOT EXISTS org_sites (
	id SERIAL NOT NULL, 
	org_id INTEGER NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	description TEXT, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	CONSTRAINT uq_org_sites_org_name UNIQUE (org_id, name)
);

-- table organizations
CREATE TABLE IF NOT EXISTS organizations (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	slug VARCHAR(64) NOT NULL, 
	settings JSONB, 
	is_default BOOLEAN NOT NULL, 
	created_by VARCHAR, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table os_compliance_results
CREATE TABLE IF NOT EXISTS os_compliance_results (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	os_family VARCHAR(16), 
	benchmark VARCHAR(64), 
	score FLOAT, 
	passed INTEGER NOT NULL, 
	failed INTEGER NOT NULL, 
	unknown INTEGER NOT NULL, 
	not_applicable INTEGER NOT NULL, 
	results JSONB NOT NULL, 
	collected_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table pam_events
CREATE TABLE IF NOT EXISTS pam_events (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	agent_ip VARCHAR(64), 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	identity_category VARCHAR(16) NOT NULL, 
	action VARCHAR(64) NOT NULL, 
	outcome VARCHAR(16) NOT NULL, 
	severity VARCHAR(16) NOT NULL, 
	computer VARCHAR(255), 
	service VARCHAR(64), 
	subject_user VARCHAR(255), 
	target_user VARCHAR(255), 
	target_group VARCHAR(255), 
	target_object TEXT, 
	source_ip VARCHAR(64), 
	process_name VARCHAR(128), 
	process_pid INTEGER, 
	detail JSONB NOT NULL, 
	ingested_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table pam_inventory
CREATE TABLE IF NOT EXISTS pam_inventory (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	host VARCHAR(255), 
	taken_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	os VARCHAR(255), 
	summary JSONB NOT NULL, 
	findings JSONB NOT NULL, 
	facts JSONB NOT NULL, 
	sudoers JSONB NOT NULL, 
	ssh_keys JSONB NOT NULL, 
	logins JSONB NOT NULL, 
	faillock JSONB NOT NULL, 
	config_hashes JSONB NOT NULL, 
	config_errors JSONB NOT NULL, 
	diff JSONB NOT NULL, 
	agent_version VARCHAR(32), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table patch_inventory
CREATE TABLE IF NOT EXISTS patch_inventory (
	agent_name VARCHAR(255) NOT NULL, 
	os_family VARCHAR(16), 
	os_name VARCHAR(255), 
	os_version VARCHAR(64), 
	os_build VARCHAR(64), 
	installed_count INTEGER, 
	pending_total INTEGER, 
	pending_security INTEGER, 
	pending_critical INTEGER, 
	last_install_at TIMESTAMP WITH TIME ZONE, 
	reboot_pending BOOLEAN, 
	reboot_since TIMESTAMP WITH TIME ZONE, 
	kernel_running VARCHAR(128), 
	kernel_installed VARCHAR(128), 
	scanned_at TIMESTAMP WITH TIME ZONE, 
	received_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	agent_version VARCHAR(32), 
	detail JSONB, 
	errors JSONB, 
	PRIMARY KEY (agent_name)
);

-- table patch_items
CREATE TABLE IF NOT EXISTS patch_items (
	id BIGSERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	item_id VARCHAR(128), 
	title VARCHAR(300), 
	severity VARCHAR(16), 
	date TIMESTAMP WITH TIME ZONE, 
	first_seen TIMESTAMP WITH TIME ZONE, 
	source VARCHAR(80), 
	extra JSONB, 
	PRIMARY KEY (id)
);

-- table patch_job_batches
CREATE TABLE IF NOT EXISTS patch_job_batches (
	id SERIAL NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	scope JSONB NOT NULL, 
	params JSONB NOT NULL, 
	concurrency INTEGER NOT NULL, 
	stop_after_failures INTEGER NOT NULL, 
	start_at TIMESTAMP WITH TIME ZONE, 
	window_end TIMESTAMP WITH TIME ZONE, 
	schedule_id INTEGER, 
	state VARCHAR(16) NOT NULL, 
	counts JSONB NOT NULL, 
	error TEXT, 
	alerted BOOLEAN NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	started_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table patch_jobs
CREATE TABLE IF NOT EXISTS patch_jobs (
	id SERIAL NOT NULL, 
	batch_id INTEGER NOT NULL, 
	agent_job_id VARCHAR(64), 
	agent_name VARCHAR(200) NOT NULL, 
	os VARCHAR(16), 
	kind VARCHAR(16) NOT NULL, 
	state VARCHAR(16) NOT NULL, 
	phase VARCHAR(32), 
	params JSONB NOT NULL, 
	progress JSONB, 
	steps JSONB NOT NULL, 
	result JSONB, 
	reboot JSONB, 
	os_before JSONB, 
	os_after JSONB, 
	log TEXT, 
	error TEXT, 
	alerts JSONB NOT NULL, 
	attempts INTEGER NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	sent_at TIMESTAMP WITH TIME ZONE, 
	started_at TIMESTAMP WITH TIME ZONE, 
	reboot_at TIMESTAMP WITH TIME ZONE, 
	back_online_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	last_event_at TIMESTAMP WITH TIME ZONE, 
	last_poll_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table patch_schedules
CREATE TABLE IF NOT EXISTS patch_schedules (
	id SERIAL NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	scope JSONB NOT NULL, 
	params JSONB NOT NULL, 
	frequency VARCHAR(8) NOT NULL, 
	weekdays JSONB NOT NULL, 
	window_start VARCHAR(5) NOT NULL, 
	window_minutes INTEGER NOT NULL, 
	timezone VARCHAR(64) NOT NULL, 
	concurrency INTEGER NOT NULL, 
	stop_after_failures INTEGER NOT NULL, 
	next_run_at TIMESTAMP WITH TIME ZONE, 
	last_run_at TIMESTAMP WITH TIME ZONE, 
	last_batch_id INTEGER, 
	last_result TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE, 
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
	replication JSONB, 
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
	container_id VARCHAR(64), 
	container_name VARCHAR, 
	k8s_namespace VARCHAR, 
	k8s_pod VARCHAR, 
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

-- table response_actions
CREATE TABLE IF NOT EXISTS response_actions (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	agent_name VARCHAR(255), 
	actor VARCHAR(255), 
	target JSONB NOT NULL, 
	target_label VARCHAR(512), 
	reason TEXT, 
	result VARCHAR(16) NOT NULL, 
	summary TEXT, 
	detail JSONB NOT NULL, 
	trace_id BIGINT, 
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

-- table response_traces
CREATE TABLE IF NOT EXISTS response_traces (
	id BIGSERIAL NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	created_by VARCHAR(255), 
	kind VARCHAR(8) NOT NULL, 
	agent_name VARCHAR(255), 
	process_name VARCHAR(255), 
	pid INTEGER, 
	ip VARCHAR(64), 
	hours INTEGER NOT NULL, 
	live BOOLEAN NOT NULL, 
	live_error TEXT, 
	data JSONB NOT NULL, 
	PRIMARY KEY (id)
);

-- table roles
CREATE TABLE IF NOT EXISTS roles (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(80) NOT NULL, 
	description TEXT, 
	permissions JSONB NOT NULL, 
	is_builtin BOOLEAN NOT NULL, 
	builtin_key VARCHAR(32), 
	tier VARCHAR(16) NOT NULL, 
	created_by VARCHAR, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (builtin_key)
);

-- table scheduled_reports
CREATE TABLE IF NOT EXISTS scheduled_reports (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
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
	muted BOOLEAN, 
	allowlist_id INTEGER, 
	PRIMARY KEY (id)
);

-- table services_credentials
CREATE TABLE IF NOT EXISTS services_credentials (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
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
	org_id INTEGER, 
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
	match_name BOOLEAN DEFAULT 'false' NOT NULL, 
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

-- table ssh_keys
CREATE TABLE IF NOT EXISTS ssh_keys (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	public_key TEXT NOT NULL, 
	fingerprint VARCHAR(80) NOT NULL, 
	key_type VARCHAR(40) NOT NULL, 
	bits INTEGER, 
	comment VARCHAR(255), 
	add_to_gateways BOOLEAN NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (fingerprint)
);

-- table syslog_sources
CREATE TABLE IF NOT EXISTS syslog_sources (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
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

-- table threat_allowlist
CREATE TABLE IF NOT EXISTS threat_allowlist (
	id SERIAL NOT NULL, 
	type VARCHAR(8) NOT NULL, 
	value VARCHAR(2048) NOT NULL, 
	note TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table threat_blocks
CREATE TABLE IF NOT EXISTS threat_blocks (
	id BIGSERIAL NOT NULL, 
	indicator_type VARCHAR(8) NOT NULL, 
	indicator_value VARCHAR(2048) NOT NULL, 
	source VARCHAR(32) NOT NULL, 
	verdict VARCHAR(12), 
	score INTEGER, 
	reason TEXT, 
	target VARCHAR(16) NOT NULL, 
	target_ref VARCHAR(64), 
	active BOOLEAN NOT NULL, 
	kept_by_admin BOOLEAN NOT NULL, 
	kept_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	released_at TIMESTAMP WITH TIME ZONE, 
	release_reason TEXT, 
	PRIMARY KEY (id)
);

-- table threat_hits
CREATE TABLE IF NOT EXISTS threat_hits (
	id BIGSERIAL NOT NULL, 
	timestamp TIMESTAMP WITH TIME ZONE NOT NULL, 
	kind VARCHAR(12) NOT NULL, 
	indicator_type VARCHAR(8), 
	indicator_value VARCHAR(2048), 
	source VARCHAR(32), 
	verdict VARCHAR(12), 
	score INTEGER, 
	rule_id INTEGER, 
	rule_name VARCHAR(255), 
	event_type VARCHAR(16), 
	event_ref VARCHAR(64), 
	agent_name VARCHAR(255), 
	site VARCHAR(255), 
	entity VARCHAR(512), 
	action VARCHAR(32) NOT NULL, 
	action_detail TEXT, 
	event JSONB NOT NULL, 
	PRIMARY KEY (id)
);

-- table threat_indicators
CREATE TABLE IF NOT EXISTS threat_indicators (
	id BIGSERIAL NOT NULL, 
	type VARCHAR(8) NOT NULL, 
	value VARCHAR(2048) NOT NULL, 
	source VARCHAR(32) NOT NULL, 
	verdict VARCHAR(12) NOT NULL, 
	score INTEGER NOT NULL, 
	categories JSONB NOT NULL, 
	tags JSONB NOT NULL, 
	malware_family VARCHAR(255), 
	note TEXT, 
	first_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	expires_at TIMESTAMP WITH TIME ZONE, 
	raw JSONB NOT NULL, 
	created_by VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table threat_lookups
CREATE TABLE IF NOT EXISTS threat_lookups (
	id BIGSERIAL NOT NULL, 
	type VARCHAR(8) NOT NULL, 
	value VARCHAR(2048) NOT NULL, 
	source VARCHAR(32) NOT NULL, 
	verdict VARCHAR(12) NOT NULL, 
	score INTEGER NOT NULL, 
	categories JSONB NOT NULL, 
	malware_family VARCHAR(255), 
	raw JSONB NOT NULL, 
	error TEXT, 
	looked_up_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);

-- table threat_policy
CREATE TABLE IF NOT EXISTS threat_policy (
	id INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	dry_run BOOLEAN NOT NULL, 
	block_malicious BOOLEAN NOT NULL, 
	block_suspicious BOOLEAN NOT NULL, 
	min_score INTEGER NOT NULL, 
	types JSONB NOT NULL, 
	scope_waf BOOLEAN NOT NULL, 
	scope_endpoints BOOLEAN NOT NULL, 
	endpoint_direction VARCHAR(8) NOT NULL, 
	scope_email BOOLEAN NOT NULL, 
	sources JSONB NOT NULL, 
	exceptions JSONB NOT NULL, 
	unblock_on_clean BOOLEAN NOT NULL, 
	raise_alerts BOOLEAN NOT NULL, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table threat_rules
CREATE TABLE IF NOT EXISTS threat_rules (
	id SERIAL NOT NULL, 
	name VARCHAR(255) NOT NULL, 
	description TEXT, 
	event_type VARCHAR(16) NOT NULL, 
	conditions JSONB NOT NULL, 
	"window" JSONB, 
	actions JSONB NOT NULL, 
	priority INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	dry_run BOOLEAN NOT NULL, 
	scope JSONB NOT NULL, 
	hits BIGINT NOT NULL, 
	last_hit_at TIMESTAMP WITH TIME ZONE, 
	last_error TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table threat_sources
CREATE TABLE IF NOT EXISTS threat_sources (
	id SERIAL NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	source_id VARCHAR(32) NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	url VARCHAR(1024), 
	config JSONB NOT NULL, 
	credentials_enc TEXT, 
	credential_hint VARCHAR(16), 
	enabled BOOLEAN NOT NULL, 
	schedule_minutes INTEGER NOT NULL, 
	last_run TIMESTAMP WITH TIME ZONE, 
	last_ok TIMESTAMP WITH TIME ZONE, 
	last_error TEXT, 
	last_test_at TIMESTAMP WITH TIME ZONE, 
	last_test_ok BOOLEAN, 
	indicators_count INTEGER NOT NULL, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (source_id)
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

-- table user_scopes
CREATE TABLE IF NOT EXISTS user_scopes (
	id SERIAL NOT NULL, 
	user_id INTEGER NOT NULL, 
	role_id INTEGER, 
	scope_kind VARCHAR(16) NOT NULL, 
	scope_ids JSONB NOT NULL, 
	updated_by VARCHAR, 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table users
CREATE TABLE IF NOT EXISTS users (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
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

-- table vapt_checks
CREATE TABLE IF NOT EXISTS vapt_checks (
	id BIGSERIAL NOT NULL, 
	scan_id BIGINT NOT NULL, 
	check_id VARCHAR(32) NOT NULL, 
	position INTEGER NOT NULL, 
	label VARCHAR(160) NOT NULL, 
	description TEXT, 
	status VARCHAR(16) NOT NULL, 
	reason TEXT, 
	worst_severity VARCHAR(12), 
	finding_count INTEGER NOT NULL, 
	targets JSONB NOT NULL, 
	probes JSONB NOT NULL, 
	requests INTEGER NOT NULL, 
	PRIMARY KEY (id)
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

-- table vapt_screenshots
CREATE TABLE IF NOT EXISTS vapt_screenshots (
	id BIGSERIAL NOT NULL, 
	scan_id BIGINT NOT NULL, 
	check_id VARCHAR(32) NOT NULL, 
	caption VARCHAR(300), 
	url TEXT, 
	png BYTEA NOT NULL, 
	width INTEGER, 
	height INTEGER, 
	note TEXT, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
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

-- table vpn_connections
CREATE TABLE IF NOT EXISTS vpn_connections (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(120) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	config_enc TEXT NOT NULL, 
	config_summary JSONB, 
	routes JSONB NOT NULL, 
	dns JSONB NOT NULL, 
	auto_connect BOOLEAN NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	desired VARCHAR(8) NOT NULL, 
	state VARCHAR(16) NOT NULL, 
	state_since TIMESTAMP WITH TIME ZONE, 
	last_error TEXT, 
	last_fix TEXT, 
	last_status JSONB, 
	assigned_ip VARCHAR(64), 
	endpoint VARCHAR(255), 
	last_connected_at TIMESTAMP WITH TIME ZONE, 
	last_test_at TIMESTAMP WITH TIME ZONE, 
	last_test JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

-- table vpn_events
CREATE TABLE IF NOT EXISTS vpn_events (
	id BIGSERIAL NOT NULL, 
	connection_id INTEGER NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	level VARCHAR(8) NOT NULL, 
	event VARCHAR(40) NOT NULL, 
	detail TEXT, 
	actor VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table vpn_profiles
CREATE TABLE IF NOT EXISTS vpn_profiles (
	id SERIAL NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	kind VARCHAR(8) NOT NULL, 
	protocol VARCHAR(16) NOT NULL, 
	cn VARCHAR(64), 
	cert_serial BIGINT, 
	cert_not_after TIMESTAMP WITH TIME ZONE, 
	public_key VARCHAR(64), 
	assigned_ip VARCHAR(32) NOT NULL, 
	secret_enc TEXT, 
	downloaded_at TIMESTAMP WITH TIME ZONE, 
	downloaded_by VARCHAR(255), 
	agent_name VARCHAR(128), 
	enroll_token_hash VARCHAR(64), 
	created_by VARCHAR(255), 
	revoked_at TIMESTAMP WITH TIME ZONE, 
	revoked_by VARCHAR(255), 
	connected BOOLEAN NOT NULL, 
	endpoint VARCHAR(255), 
	last_handshake TIMESTAMP WITH TIME ZONE, 
	connected_since TIMESTAMP WITH TIME ZONE, 
	rx_bytes BIGINT, 
	tx_bytes BIGINT, 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name), 
	UNIQUE (cn)
);

-- table vpn_server
CREATE TABLE IF NOT EXISTS vpn_server (
	id SERIAL NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	protocol VARCHAR(16) NOT NULL, 
	port INTEGER NOT NULL, 
	subnet VARCHAR(32) NOT NULL, 
	server_ip VARCHAR(32), 
	public_endpoint VARCHAR(255), 
	push_routes JSONB NOT NULL, 
	dns JSONB NOT NULL, 
	full_access BOOLEAN NOT NULL, 
	state VARCHAR(16) NOT NULL, 
	state_since TIMESTAMP WITH TIME ZONE, 
	last_error TEXT, 
	last_fix TEXT, 
	last_status JSONB, 
	secrets_enc TEXT, 
	summary JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id)
);

-- table vpn_server_events
CREATE TABLE IF NOT EXISTS vpn_server_events (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
	level VARCHAR(8) NOT NULL, 
	event VARCHAR(40) NOT NULL, 
	profile_id INTEGER, 
	detail TEXT, 
	actor VARCHAR(255), 
	PRIMARY KEY (id)
);

-- table vuln_cve_cache
CREATE TABLE IF NOT EXISTS vuln_cve_cache (
	cve VARCHAR(64) NOT NULL, 
	summary TEXT, 
	published TIMESTAMP WITH TIME ZONE, 
	cvss FLOAT, 
	cvss_vector VARCHAR(200), 
	cvss_version VARCHAR(8), 
	cvss_source VARCHAR(16), 
	cwe JSONB, 
	"references" JSONB, 
	epss FLOAT, 
	epss_percentile FLOAT, 
	epss_date DATE, 
	kev BOOLEAN NOT NULL, 
	kev_added DATE, 
	kev_due DATE, 
	kev_ransomware BOOLEAN, 
	kev_name VARCHAR(255), 
	nvd_checked_at TIMESTAMP WITH TIME ZONE, 
	epss_checked_at TIMESTAMP WITH TIME ZONE, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (cve)
);

-- table vuln_findings
CREATE TABLE IF NOT EXISTS vuln_findings (
	id SERIAL NOT NULL, 
	agent_name VARCHAR(255) NOT NULL, 
	cve VARCHAR(64) NOT NULL, 
	product VARCHAR(255) NOT NULL, 
	packages VARCHAR(512), 
	installed_version VARCHAR(255), 
	fixed_version VARCHAR(255), 
	fix_ref VARCHAR(128), 
	advisory VARCHAR(128), 
	source VARCHAR(16) NOT NULL, 
	confidence VARCHAR(8) NOT NULL, 
	cvss FLOAT, 
	cvss_vector VARCHAR(200), 
	vendor_severity VARCHAR(32), 
	severity VARCHAR(16) NOT NULL, 
	epss FLOAT, 
	epss_percentile FLOAT, 
	kev BOOLEAN NOT NULL, 
	kev_due DATE, 
	state VARCHAR(16) NOT NULL, 
	first_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	last_seen TIMESTAMP WITH TIME ZONE NOT NULL, 
	fixed_at TIMESTAMP WITH TIME ZONE, 
	accepted_by VARCHAR(255), 
	accepted_reason TEXT, 
	accepted_until TIMESTAMP WITH TIME ZONE, 
	accepted_at TIMESTAMP WITH TIME ZONE, 
	kev_alerted_at TIMESTAMP WITH TIME ZONE, 
	new_alerted_at TIMESTAMP WITH TIME ZONE, 
	detail JSONB, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_vuln_finding UNIQUE (agent_name, cve, product)
);

-- table vuln_inventory
CREATE TABLE IF NOT EXISTS vuln_inventory (
	agent_name VARCHAR(255) NOT NULL, 
	os_family VARCHAR(16), 
	os_id VARCHAR(64), 
	os_version VARCHAR(64), 
	os_name VARCHAR(255), 
	os_build VARCHAR(64), 
	os_facts JSONB, 
	pkg_format VARCHAR(16), 
	items JSONB, 
	advisories JSONB, 
	item_count INTEGER, 
	items_hash VARCHAR(64), 
	matched_hash VARCHAR(64), 
	scanned_at TIMESTAMP WITH TIME ZONE, 
	received_at TIMESTAMP WITH TIME ZONE, 
	changed_at TIMESTAMP WITH TIME ZONE, 
	matched_at TIMESTAMP WITH TIME ZONE, 
	match_summary JSONB, 
	errors JSONB, 
	agent_version VARCHAR(32), 
	PRIMARY KEY (agent_name)
);

-- table vuln_settings
CREATE TABLE IF NOT EXISTS vuln_settings (
	id SERIAL NOT NULL, 
	nvd_api_key_enc TEXT, 
	nvd_api_key_hint VARCHAR(16), 
	msrc_months INTEGER NOT NULL, 
	rematch_hours INTEGER NOT NULL, 
	sources JSONB, 
	custom_mappings JSONB, 
	status JSONB, 
	sync_requested_at TIMESTAMP WITH TIME ZONE, 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table vuln_source_cache
CREATE TABLE IF NOT EXISTS vuln_source_cache (
	key VARCHAR(255) NOT NULL, 
	data JSONB, 
	modified VARCHAR(64), 
	fetched_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (key)
);

-- table waf_backend_groups
CREATE TABLE IF NOT EXISTS waf_backend_groups (
	id SERIAL NOT NULL, 
	name VARCHAR(80) NOT NULL, 
	description TEXT, 
	servers JSONB NOT NULL, 
	lb_method VARCHAR(16) NOT NULL, 
	host_header VARCHAR(16) NOT NULL, 
	host_header_value VARCHAR(255), 
	verify_origin_cert BOOLEAN NOT NULL, 
	sni_name VARCHAR(255), 
	health JSONB, 
	max_fails INTEGER NOT NULL, 
	fail_timeout_s INTEGER NOT NULL, 
	connect_timeout_s INTEGER NOT NULL, 
	read_timeout_s INTEGER NOT NULL, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (name)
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

-- table waf_cloud_lbs
CREATE TABLE IF NOT EXISTS waf_cloud_lbs (
	id SERIAL NOT NULL, 
	account_id INTEGER NOT NULL, 
	group_id INTEGER NOT NULL, 
	nlb_ocid VARCHAR(255), 
	display_name VARCHAR(120), 
	state VARCHAR(20), 
	public_ip VARCHAR(64), 
	subnet_id VARCHAR(255), 
	backends JSONB, 
	work_request_id VARCHAR(255), 
	last_error TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (group_id)
);

-- table waf_cloud_nodes
CREATE TABLE IF NOT EXISTS waf_cloud_nodes (
	id SERIAL NOT NULL, 
	mode VARCHAR(16) NOT NULL, 
	account_id INTEGER, 
	group_id INTEGER, 
	gateway_id INTEGER, 
	gateway_name VARCHAR(120), 
	display_name VARCHAR(120), 
	state VARCHAR(20) NOT NULL, 
	step VARCHAR(32), 
	phase VARCHAR(32), 
	instance_ocid VARCHAR(255), 
	instance_state VARCHAR(32), 
	private_ip VARCHAR(64), 
	public_ip VARCHAR(64), 
	shape VARCHAR(80), 
	ocpus FLOAT, 
	memory_gb FLOAT, 
	boot_volume_gb INTEGER, 
	availability_domain VARCHAR(120), 
	subnet_id VARCHAR(255), 
	image_id VARCHAR(255), 
	assign_public_ip BOOLEAN, 
	ssh_key_ids JSONB, 
	lb_backend BOOLEAN NOT NULL, 
	setup_args JSONB, 
	control_url VARCHAR(500), 
	bootstrap_sha256 VARCHAR(64), 
	bootstrap_expires_at TIMESTAMP WITH TIME ZONE, 
	bootstrap_used_at TIMESTAMP WITH TIME ZONE, 
	bootstrap_enc TEXT, 
	bootstrap_key_sha256 VARCHAR(64), 
	bootstrap_key_expires_at TIMESTAMP WITH TIME ZONE, 
	steps JSONB, 
	error TEXT, 
	attempts INTEGER NOT NULL, 
	work_request_id VARCHAR(255), 
	step_started_at TIMESTAMP WITH TIME ZONE, 
	next_run_at TIMESTAMP WITH TIME ZONE, 
	autoscale BOOLEAN NOT NULL, 
	pool VARCHAR(16), 
	pool_state JSONB, 
	provider VARCHAR(16), 
	cm_account_id INTEGER, 
	provider_spec JSONB, 
	provider_state JSONB, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	finished_at TIMESTAMP WITH TIME ZONE, 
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

-- table waf_dns_checks
CREATE TABLE IF NOT EXISTS waf_dns_checks (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	host_id INTEGER, 
	name VARCHAR(255) NOT NULL, 
	record_type VARCHAR(8), 
	ttl VARCHAR(12), 
	proxied INTEGER NOT NULL, 
	status VARCHAR(24), 
	answer JSONB, 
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
	src_city VARCHAR(80), 
	src_asn INTEGER, 
	src_asn_org VARCHAR(160), 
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
	ha_router_id INTEGER NOT NULL, 
	ha_interface VARCHAR(32), 
	dns_provider_id INTEGER, 
	front_door VARCHAR(16), 
	cloud JSONB, 
	dns_failover JSONB, 
	dns_state JSONB, 
	lb_pair JSONB, 
	scaling JSONB, 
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
	drain BOOLEAN NOT NULL, 
	standby BOOLEAN NOT NULL, 
	role VARCHAR(8), 
	load JSONB, 
	ha JSONB, 
	origin_health JSONB, 
	origin_traffic JSONB, 
	pending_commands JSONB, 
	command_results JSONB, 
	served_manifest JSONB, 
	served_manifest_version VARCHAR(32), 
	serving JSONB, 
	serving_version VARCHAR(32), 
	serving_at TIMESTAMP WITH TIME ZONE, 
	connectivity JSONB, 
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

-- table waf_node_metrics
CREATE TABLE IF NOT EXISTS waf_node_metrics (
	id BIGSERIAL NOT NULL, 
	ts TIMESTAMP WITH TIME ZONE NOT NULL, 
	gateway_id INTEGER NOT NULL, 
	cpu_pct FLOAT, 
	mem_pct FLOAT, 
	mem_used_mb FLOAT, 
	mem_total_mb FLOAT, 
	connections INTEGER, 
	rps FLOAT, 
	requests INTEGER, 
	load1 FLOAT, 
	interval_s FLOAT, 
	PRIMARY KEY (id)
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
	health JSONB, 
	backend_group_id INTEGER, 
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

-- table waf_scaling_actions
CREATE TABLE IF NOT EXISTS waf_scaling_actions (
	id SERIAL NOT NULL, 
	group_id INTEGER NOT NULL, 
	group_name VARCHAR(120), 
	direction VARCHAR(8) NOT NULL, 
	kind VARCHAR(16) NOT NULL, 
	trigger VARCHAR(16), 
	state VARCHAR(16) NOT NULL, 
	step VARCHAR(32), 
	count INTEGER NOT NULL, 
	nodes_before INTEGER, 
	nodes_target INTEGER, 
	reasons JSONB, 
	metrics JSONB, 
	job_ids JSONB, 
	gateway_ids JSONB, 
	gateway_names JSONB, 
	drain JSONB, 
	mirrored JSONB, 
	advice TEXT, 
	steps JSONB, 
	error TEXT, 
	created_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	step_started_at TIMESTAMP WITH TIME ZONE, 
	finished_at TIMESTAMP WITH TIME ZONE, 
	PRIMARY KEY (id)
);

-- table waf_scaling_policies
CREATE TABLE IF NOT EXISTS waf_scaling_policies (
	id SERIAL NOT NULL, 
	group_id INTEGER NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	mode VARCHAR(16) NOT NULL, 
	paused BOOLEAN NOT NULL, 
	paused_reason TEXT, 
	paused_by VARCHAR(255), 
	paused_at TIMESTAMP WITH TIME ZONE, 
	min_nodes INTEGER NOT NULL, 
	max_nodes INTEGER NOT NULL, 
	metrics JSONB, 
	out_window_min INTEGER NOT NULL, 
	in_window_min INTEGER NOT NULL, 
	step_out INTEGER NOT NULL, 
	step_in INTEGER NOT NULL, 
	cooldown_out_min INTEGER NOT NULL, 
	cooldown_in_min INTEGER NOT NULL, 
	schedules JSONB, 
	timezone VARCHAR(64) NOT NULL, 
	max_changes_per_hour INTEGER NOT NULL, 
	protect_manual BOOLEAN NOT NULL, 
	scale_in_scope VARCHAR(16) NOT NULL, 
	scale_in_pick VARCHAR(16) NOT NULL, 
	drain_timeout_s INTEGER NOT NULL, 
	drain_connections INTEGER NOT NULL, 
	account_id INTEGER, 
	warm_pool INTEGER NOT NULL, 
	last_eval_at TIMESTAMP WITH TIME ZONE, 
	last_evaluation JSONB, 
	created_by VARCHAR(255), 
	updated_by VARCHAR(255), 
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (group_id)
);

-- table waf_site_deploy_state
CREATE TABLE IF NOT EXISTS waf_site_deploy_state (
	site_id INTEGER NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	status_since TIMESTAMP WITH TIME ZONE NOT NULL, 
	bad_since TIMESTAMP WITH TIME ZONE, 
	detail JSONB, 
	checked_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (site_id)
);

-- table waf_sites
CREATE TABLE IF NOT EXISTS waf_sites (
	id SERIAL NOT NULL, 
	org_id INTEGER, 
	name VARCHAR(120) NOT NULL, 
	hostname VARCHAR(255) NOT NULL, 
	upstream VARCHAR(255), 
	mode VARCHAR(16) NOT NULL, 
	tls BOOLEAN NOT NULL, 
	owner VARCHAR(120), 
	notes TEXT, 
	cache_enabled BOOLEAN NOT NULL, 
	cache_ttl_s INTEGER NOT NULL, 
	cache_extensions JSONB, 
	cache_generation INTEGER NOT NULL, 
	cache_purged_at TIMESTAMP WITH TIME ZONE, 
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
	served_waf INTEGER NOT NULL, 
	served_origin INTEGER NOT NULL, 
	served_cache INTEGER NOT NULL, 
	cache_hit INTEGER NOT NULL, 
	cache_miss INTEGER NOT NULL, 
	cache_expired INTEGER NOT NULL, 
	cache_revalidated INTEGER NOT NULL, 
	cache_bypass INTEGER NOT NULL, 
	cache_stale INTEGER NOT NULL, 
	cache_dynamic INTEGER NOT NULL, 
	cache_none INTEGER NOT NULL, 
	bytes_cached BIGINT NOT NULL, 
	origin_requests INTEGER NOT NULL, 
	origin_failed INTEGER NOT NULL, 
	origin_bytes BIGINT NOT NULL, 
	uct_n INTEGER NOT NULL, 
	uct_sum FLOAT NOT NULL, 
	uht_n INTEGER NOT NULL, 
	uht_sum FLOAT NOT NULL, 
	pageviews INTEGER NOT NULL, 
	visits INTEGER NOT NULL, 
	html_2xx INTEGER NOT NULL, 
	dims JSONB, 
	endpoints JSONB, 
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

-- table windows_builds
CREATE TABLE IF NOT EXISTS windows_builds (
	id SERIAL NOT NULL, 
	build VARCHAR(16) NOT NULL, 
	label VARCHAR(128), 
	latest_ubr INTEGER, 
	latest_kb VARCHAR(32), 
	released_at TIMESTAMP WITH TIME ZONE, 
	note VARCHAR(255), 
	updated_by VARCHAR(255), 
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(), 
	PRIMARY KEY (id), 
	UNIQUE (build)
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
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "agent_ip" VARCHAR(64);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "event_id" INTEGER;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "identity_category" VARCHAR(16);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR(64);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR(16) DEFAULT 'success' NOT NULL;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16) DEFAULT 'info' NOT NULL;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "record_number" BIGINT;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "computer" VARCHAR(255);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "domain" VARCHAR(255);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "subject_user" VARCHAR(255);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "subject_sid" VARCHAR(128);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "subject_domain" VARCHAR(255);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "target_user" VARCHAR(512);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "target_sid" VARCHAR(128);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "target_domain" VARCHAR(255);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "target_group" VARCHAR(255);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "target_object" TEXT;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "source_ip" VARCHAR(64);
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "privileged" BOOLEAN;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "ad_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "domain" VARCHAR(255);
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "role" VARCHAR(32);
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "collected_on" VARCHAR(255);
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "taken_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "errors" JSONB;
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "diff" JSONB;
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "objects_count" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "duration_ms" INTEGER;
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR(32);
ALTER TABLE "ad_inventory" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "inventory_id" BIGINT;
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "domain" VARCHAR(255);
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "name" VARCHAR(512);
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "sid" VARCHAR(128);
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "guid" VARCHAR(64);
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "attributes" JSONB;
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "findings" JSONB;
ALTER TABLE "ad_objects_snapshot" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "agent_download_tokens" ADD COLUMN IF NOT EXISTS "token_hash" VARCHAR(64);
ALTER TABLE "agent_download_tokens" ADD COLUMN IF NOT EXISTS "release_id" INTEGER;
ALTER TABLE "agent_download_tokens" ADD COLUMN IF NOT EXISTS "job_id" INTEGER;
ALTER TABLE "agent_download_tokens" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(200);
ALTER TABLE "agent_download_tokens" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_download_tokens" ADD COLUMN IF NOT EXISTS "used_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_download_tokens" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "token_hash" VARCHAR(64);
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "group_name" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "used_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "used_from_ip" VARCHAR;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "revoked" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "mqtt_host" VARCHAR(253);
ALTER TABLE "agent_enrollments" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "agent_groups" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "agent_groups" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
ALTER TABLE "agent_groups" ADD COLUMN IF NOT EXISTS "group_name" VARCHAR;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "os_family" VARCHAR(16);
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "collected_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "received_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR(32);
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "posture" JSONB;
ALTER TABLE "agent_posture" ADD COLUMN IF NOT EXISTS "errors" JSONB;
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "os" VARCHAR(16);
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "version" VARCHAR(32);
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "file_name" VARCHAR(255);
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "path" TEXT;
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "sha256" VARCHAR(64);
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "size" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "min_from_version" VARCHAR(32);
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "notes" TEXT;
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "source" VARCHAR(16) DEFAULT 'upload' NOT NULL;
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "uploaded_by" VARCHAR(255);
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "uploaded_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "agent_releases" ADD COLUMN IF NOT EXISTS "is_current" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "name" VARCHAR(200);
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "scope" JSONB;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "releases" JSONB;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "concurrency" INTEGER DEFAULT 5 NOT NULL;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "stop_after_failures" INTEGER DEFAULT 3 NOT NULL;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "start_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'queued' NOT NULL;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "counts" JSONB;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_update_batches" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "batch_id" INTEGER;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(200);
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "os" VARCHAR(16);
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "from_version" VARCHAR(32);
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "to_version" VARCHAR(32);
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "release_id" INTEGER;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'queued' NOT NULL;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "steps" JSONB;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "helper_log" TEXT;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "attempts" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "sent_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agent_update_jobs" ADD COLUMN IF NOT EXISTS "last_event_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "site_id" INTEGER;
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
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "update_report" JSONB;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "decommission" JSONB;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "k8s_cluster" VARCHAR;
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "k8s_node" VARCHAR;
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
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "name" VARCHAR(128);
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_severity" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_change" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_source" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "match_category" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "channels" JSONB;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "escalate_after_minutes" INTEGER;
ALTER TABLE "alert_routing_rules" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "component" VARCHAR(16);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR(255);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "file" VARCHAR(1024);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "backup_path" VARCHAR(1024);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "diff" TEXT;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "notes" JSONB;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "status" VARCHAR(32);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "tested" JSONB;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "reloaded" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "restart_required" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "rollback_available" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "rolled_back_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "rolled_back_by" VARCHAR(255);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "applied_by" VARCHAR(255);
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "apm_config_changes" ADD COLUMN IF NOT EXISTS "result" JSONB;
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
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "forms_sessions" INTEGER;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "forms_cpu_pct" FLOAT;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "forms_rss_bytes" BIGINT;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "forms_oldest_s" FLOAT;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "forms_by_user" JSONB;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "forms_runtimes" JSONB;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "reports_running" INTEGER;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "reports_queued" INTEGER;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "reports_failed" INTEGER;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "reports_finished" INTEGER;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "reports_engines" INTEGER;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "reports" JSONB;
ALTER TABLE "apm_forms_reports" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "scope" VARCHAR(255) DEFAULT '' NOT NULL;
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "label" VARCHAR(160);
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "record" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "last_snapshot_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_workflow_settings" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "apm_workflow_snapshots" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "apm_workflow_snapshots" ADD COLUMN IF NOT EXISTS "scope" VARCHAR(255) DEFAULT '' NOT NULL;
ALTER TABLE "apm_workflow_snapshots" ADD COLUMN IF NOT EXISTS "taken_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "apm_workflow_snapshots" ADD COLUMN IF NOT EXISTS "partial" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "apm_workflow_snapshots" ADD COLUMN IF NOT EXISTS "size_bytes" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "apm_workflow_snapshots" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "apm_workflow_snapshots" ADD COLUMN IF NOT EXISTS "graph" JSONB;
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
ALTER TABLE "audit_logs" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "vendor" VARCHAR(32);
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "config" JSONB;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "credential_hint" VARCHAR(32);
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "last_test" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "last_sync" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "last_sync_count" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "av_connectors" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "connector_id" INTEGER;
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "vendor" VARCHAR(32);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "vendor_id" VARCHAR(255);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "host" VARCHAR(255);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "host_id" VARCHAR(255);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "user" VARCHAR(255);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "file" TEXT;
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "hash" VARCHAR(64);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "hash_sha1" VARCHAR(40);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "threat" VARCHAR(255);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "severity" INTEGER DEFAULT 3 NOT NULL;
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "action" VARCHAR(64);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "status" VARCHAR(32);
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "alerted" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "av_detections" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "av_host_map" ADD COLUMN IF NOT EXISTS "connector_id" INTEGER;
ALTER TABLE "av_host_map" ADD COLUMN IF NOT EXISTS "av_host_id" VARCHAR(255);
ALTER TABLE "av_host_map" ADD COLUMN IF NOT EXISTS "av_hostname" VARCHAR(255);
ALTER TABLE "av_host_map" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "av_host_map" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "av_host_map" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "connector_id" INTEGER;
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "value" VARCHAR(2048);
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "active" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "ok" BOOLEAN;
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "vendor_ref" VARCHAR(255);
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "note" TEXT;
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "pushed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "removed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "av_push_results" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "bucket" VARCHAR(255);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "prefix" VARCHAR(512);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "region" VARCHAR(64);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "endpoint" VARCHAR(512);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "path_style" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "storage_class" VARCHAR(40);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "sse" VARCHAR(40);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "kms_key_id" VARCHAR(512);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "oci_namespace" VARCHAR(128);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "oci_account_id" INTEGER;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "account_name" VARCHAR(128);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "config" JSONB;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "credential_hint" VARCHAR(160);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "last_test_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "last_test_error" TEXT;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "last_test_detail" JSONB;
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "backup_destinations" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "destination_id" INTEGER;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "source" JSONB;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "backup_cred_enc" TEXT;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "backup_cred_hint" VARCHAR(160);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "schedule" JSONB;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "run_window" JSONB;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "keep_last" INTEGER;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "keep_days" INTEGER;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "options" JSONB;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "encryption_keys_enc" TEXT;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "encryption_key_id" VARCHAR(32);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "next_run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "last_run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "last_run_state" VARCHAR(20);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "last_success_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "missed_alerted_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "backup_policies" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "policy_id" INTEGER;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "policy_name" VARCHAR(120);
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "destination_id" INTEGER;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "trigger" VARCHAR(16) DEFAULT 'manual' NOT NULL;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "retry_of" INTEGER;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "state" VARCHAR(20) DEFAULT 'queued' NOT NULL;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "size_bytes" BIGINT;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "duration_s" FLOAT;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "objects" JSONB;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "checksum" VARCHAR(64);
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "encrypted" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "key_id" VARCHAR(32);
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "artifact" JSONB;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "upload" JSONB;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "progress" JSONB;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "steps" JSONB;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "retention" JSONB;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "last_poll_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "backup_runs" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_cpu_core_percent" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_cpu_breakdown" JSONB;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_throttled" JSONB;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_events_per_min" FLOAT;
ALTER TABLE "capacity_monitoring_events" ADD COLUMN IF NOT EXISTS "agent_cpu_budget_percent" FLOAT;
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
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16) DEFAULT 'oci' NOT NULL;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "region" VARCHAR(64);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "tenancy_ocid" VARCHAR(255);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "user_ocid" VARCHAR(255);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "fingerprint" VARCHAR(64);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "compartment_ocid" VARCHAR(255);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "key_enc" TEXT;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "key_hint" VARCHAR(120);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "defaults" JSONB;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "last_test_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "last_test_error" TEXT;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "last_test_detail" JSONB;
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_accounts" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "day" DATE;
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "service" VARCHAR(256);
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "region" VARCHAR(64) DEFAULT '' NOT NULL;
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "resource_id" VARCHAR(512) DEFAULT '' NOT NULL;
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "amount" FLOAT;
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "currency" VARCHAR(8);
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "estimated" BOOLEAN;
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "cloud_costs" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "event_id" VARCHAR(256);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "actor" VARCHAR(256);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR(256);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "service" VARCHAR(128);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "resource" VARCHAR(512);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "region" VARCHAR(64);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "source_ip" VARCHAR(64);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR(32);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "severity" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "category" VARCHAR(32);
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "mfa" BOOLEAN;
ALTER TABLE "cloud_events" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "finding_id" VARCHAR(512);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "severity_num" INTEGER;
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "title" VARCHAR(512);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "category" VARCHAR(256);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "resource" VARCHAR(512);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "resource_type" VARCHAR(128);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "region" VARCHAR(64);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "status" VARCHAR(32);
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "alerted_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_findings" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "src_resource" VARCHAR(512);
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "dst_ip" VARCHAR(64);
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "dst_port" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_flow_baselines" ADD COLUMN IF NOT EXISTS "bytes" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "network" VARCHAR(256);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "subnet" VARCHAR(256);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "src_ip" VARCHAR(64);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "dst_ip" VARCHAR(64);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "src_port" INTEGER;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "dst_port" INTEGER;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "protocol" VARCHAR(16);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "bytes" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "packets" BIGINT;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "action" VARCHAR(16);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "src_resource" VARCHAR(512);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "dst_resource" VARCHAR(512);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "flow_class" VARCHAR(24);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "unexpected" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "cloud_flows" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "region" VARCHAR(64);
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "resource_type" VARCHAR(64);
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "resource_id" VARCHAR(256);
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "resource_name" VARCHAR(256);
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "metric" VARCHAR(96);
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "value" FLOAT;
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "unit" VARCHAR(24);
ALTER TABLE "cloud_metrics" ADD COLUMN IF NOT EXISTS "dims" JSONB;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "credential_hint" VARCHAR(160);
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "config" JSONB;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "regions" JSONB;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "oci_account_id" INTEGER;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "schedules" JSONB;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "budget_per_min" INTEGER DEFAULT 60 NOT NULL;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "retention_days" INTEGER;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_sync" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_sync_ok" BOOLEAN;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_summary" JSONB;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_test_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_test_error" TEXT;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "last_test_detail" JSONB;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "state" JSONB;
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_mon_accounts" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "region" VARCHAR(64);
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "resource_type" VARCHAR(64);
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "resource_id" VARCHAR(512);
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "name" VARCHAR(256);
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "state" VARCHAR(64);
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "prev_state" VARCHAR(64);
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "state_changed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "attributes" JSONB;
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "cloud_resources" ADD COLUMN IF NOT EXISTS "gone_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "container_events" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "container_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "container_events" ADD COLUMN IF NOT EXISTS "container_id" VARCHAR(64);
ALTER TABLE "container_events" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "container_events" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(32);
ALTER TABLE "container_events" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "container_events" ADD COLUMN IF NOT EXISTS "actor" VARCHAR(255);
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "runtimes" JSONB;
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "absent" JSONB;
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "k8s_cluster" VARCHAR(128);
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "k8s_node" VARCHAR(255);
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "k8s" JSONB;
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "agent_container" VARCHAR(64);
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "containers_total" INTEGER;
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "containers_running" INTEGER;
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "inventory_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "stats_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "container_hosts" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "container_id" VARCHAR(64);
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "cpu_percent" FLOAT;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "mem_bytes" BIGINT;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "mem_limit" BIGINT;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "rx_bytes" BIGINT;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "tx_bytes" BIGINT;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "rx_rate" FLOAT;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "tx_rate" FLOAT;
ALTER TABLE "container_stats" ADD COLUMN IF NOT EXISTS "pids" INTEGER;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "runtime" VARCHAR(32);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "container_id" VARCHAR(64);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "image" VARCHAR(512);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "image_id" VARCHAR(160);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "image_digest" VARCHAR(160);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "state" VARCHAR(32);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "status_text" VARCHAR(255);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "created" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "exit_code" INTEGER;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "oom_killed" BOOLEAN;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "reason" VARCHAR(300);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "restart_count" INTEGER;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "privileged" BOOLEAN;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "labels" JSONB;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "ports" JSONB;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "mounts" JSONB;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "networks" JSONB;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "ips" JSONB;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "network_mode" VARCHAR(128);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "command" VARCHAR(500);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "actions" JSONB;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "endpoint" VARCHAR(255);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "k8s_cluster" VARCHAR(128);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "k8s_namespace" VARCHAR(255);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "k8s_pod" VARCHAR(255);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "k8s_container" VARCHAR(255);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "k8s_pod_uid" VARCHAR(64);
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "k8s" JSONB;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "pid" INTEGER;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "cpu_percent" FLOAT;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "mem_bytes" BIGINT;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "mem_limit" BIGINT;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "rx_rate" FLOAT;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "tx_rate" FLOAT;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "stats_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "containers" ADD COLUMN IF NOT EXISTS "gone_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "extra" JSONB;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "secrets_enc" TEXT;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "last_test" JSONB;
ALTER TABLE "credential_storage" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "dashboard_homes" ADD COLUMN IF NOT EXISTS "user_email" VARCHAR(255);
ALTER TABLE "dashboard_homes" ADD COLUMN IF NOT EXISTS "dashboard_id" INTEGER;
ALTER TABLE "dashboard_versions" ADD COLUMN IF NOT EXISTS "dashboard_id" INTEGER;
ALTER TABLE "dashboard_versions" ADD COLUMN IF NOT EXISTS "version" INTEGER;
ALTER TABLE "dashboard_versions" ADD COLUMN IF NOT EXISTS "snapshot" JSONB;
ALTER TABLE "dashboard_versions" ADD COLUMN IF NOT EXISTS "message" VARCHAR(255);
ALTER TABLE "dashboard_versions" ADD COLUMN IF NOT EXISTS "saved_by" VARCHAR(255);
ALTER TABLE "dashboard_versions" ADD COLUMN IF NOT EXISTS "saved_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "owner" VARCHAR(255);
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "shared" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "layout" JSONB;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "panels" JSONB;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "variables" JSONB;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "refresh" VARCHAR(8) DEFAULT 'off' NOT NULL;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "time_range" JSONB;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "starter" VARCHAR(32);
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "version" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "dashboards" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "index_name" VARCHAR(128);
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "table_name" VARCHAR(128);
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'building' NOT NULL;
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "method" VARCHAR(32);
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "rows_estimate" BIGINT;
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "seconds" FLOAT;
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "db_index_builds" ADD COLUMN IF NOT EXISTS "started_by" VARCHAR(255);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "name" VARCHAR(160);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(16);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "primary_agent" VARCHAR(255);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "primary_service" VARCHAR(255);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "standby_agent" VARCHAR(255);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "standby_service" VARCHAR(255);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "lag_warn_s" FLOAT DEFAULT 60.0 NOT NULL;
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "lag_crit_s" FLOAT DEFAULT 300.0 NOT NULL;
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "notes" TEXT;
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "db_replication_pairs" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "engine" VARCHAR(16);
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "service_name" VARCHAR(255);
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "role" VARCHAR(16);
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "health" VARCHAR(16);
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "apply_lag_s" FLOAT;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "transport_lag_s" FLOAT;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "lag_bytes" FLOAT;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "gap" BOOLEAN;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "apply_running" BOOLEAN;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "transport_running" BOOLEAN;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "switchover_status" VARCHAR(64);
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "errors" JSONB;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "db_replication_samples" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "desktop_inventory_state" ADD COLUMN IF NOT EXISTS "software_collected_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "desktop_inventory_state" ADD COLUMN IF NOT EXISTS "software_count" INTEGER;
ALTER TABLE "desktop_inventory_state" ADD COLUMN IF NOT EXISTS "software_os" VARCHAR(16);
ALTER TABLE "desktop_inventory_state" ADD COLUMN IF NOT EXISTS "software_error" TEXT;
ALTER TABLE "desktop_inventory_state" ADD COLUMN IF NOT EXISTS "software_error_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "desktop_inventory_state" ADD COLUMN IF NOT EXISTS "software_requested_by" VARCHAR(255);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "name" VARCHAR(300);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "version" VARCHAR(128);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "publisher" VARCHAR(255);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "install_location" VARCHAR(1024);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "install_date" VARCHAR(32);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "arch" VARCHAR(32);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "executables" JSONB;
ALTER TABLE "desktop_software" ADD COLUMN IF NOT EXISTS "collected_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "email_connectors" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "connector_id" INTEGER;
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "graph_id" VARCHAR(64);
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "activity" VARCHAR(255);
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "category" VARCHAR(64);
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "result" VARCHAR(32);
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "initiated_by" VARCHAR(255);
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "targets" JSONB;
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "service" VARCHAR(64);
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "entra_audit" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "tenant_id" VARCHAR(128);
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "tenant_domain" VARCHAR(255);
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "config" JSONB;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "credential_hint" VARCHAR(32);
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "last_test" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "last_test_detail" JSONB;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "last_sync" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "last_sync_count" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "entra_connectors" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "connector_id" INTEGER;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "taken_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "roles" JSONB;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "risky_users" JSONB;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "risk_detections" JSONB;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "ca_policies" JSONB;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "errors" JSONB;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "diff" JSONB;
ALTER TABLE "entra_inventory" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "connector_id" INTEGER;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "graph_id" VARCHAR(64);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "user_principal_name" VARCHAR(255);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "user_display_name" VARCHAR(255);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "user_id" VARCHAR(64);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "app" VARCHAR(255);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "client_app" VARCHAR(64);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "ip" VARCHAR(64);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "city" VARCHAR(128);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "country" VARCHAR(16);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "status_code" INTEGER;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "failure_reason" TEXT;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "success" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "interactive" BOOLEAN;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "risk_level" VARCHAR(16);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "risk_state" VARCHAR(32);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "risk_events" JSONB;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "conditional_access" VARCHAR(32);
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "legacy_auth" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "entra_signins" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "reason" TEXT;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "owner" VARCHAR(255);
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16) DEFAULT 'allowlist' NOT NULL;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "action" VARCHAR(8) DEFAULT 'mute' NOT NULL;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "scope" VARCHAR(8) DEFAULT 'all' NOT NULL;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "scope_groups" JSONB;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "scope_sites" JSONB;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "scope_agents" JSONB;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "matchers" JSONB;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "hits_total" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "hits_24h" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "last_hit_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "event_allowlist" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "event_allowlist_hits" ADD COLUMN IF NOT EXISTS "entry_id" INTEGER;
ALTER TABLE "event_allowlist_hits" ADD COLUMN IF NOT EXISTS "hour" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "event_allowlist_hits" ADD COLUMN IF NOT EXISTS "count" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "event_allowlist_hits" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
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
ALTER TABLE "install_addresses" ADD COLUMN IF NOT EXISTS "value" VARCHAR(253);
ALTER TABLE "install_addresses" ADD COLUMN IF NOT EXISTS "label" VARCHAR(120);
ALTER TABLE "install_addresses" ADD COLUMN IF NOT EXISTS "is_default" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "install_addresses" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "install_addresses" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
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
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "name" VARCHAR(40);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "mode" VARCHAR(8) DEFAULT 'api' NOT NULL;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "auth_kind" VARCHAR(16);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "api_server" VARCHAR(512);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "kube_context" VARCHAR(255);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "credential_hint" VARCHAR(200);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "verify_tls" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "proxy_url" VARCHAR(512);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "namespaces" JSONB;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "server_version" VARCHAR(64);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_sync" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_sync_ok" BOOLEAN;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_ok_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_summary" JSONB;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_test_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_test_error" TEXT;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "last_test_detail" JSONB;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "state" JSONB;
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "k8s_clusters" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "cluster_id" INTEGER;
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "first_ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "uid" VARCHAR(64);
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "count" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "type" VARCHAR(16);
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "reason" VARCHAR(128);
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "message" TEXT;
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "namespace" VARCHAR(253);
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(40);
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "name" VARCHAR(253);
ALTER TABLE "k8s_events" ADD COLUMN IF NOT EXISTS "source" VARCHAR(255);
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "cluster_id" INTEGER;
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "scope" VARCHAR(16);
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "namespace" VARCHAR(253);
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "name" VARCHAR(253);
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "container" VARCHAR(253);
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "metric" VARCHAR(48);
ALTER TABLE "k8s_metrics" ADD COLUMN IF NOT EXISTS "value" FLOAT;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "cluster" VARCHAR(128);
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "token_hash" VARCHAR(64);
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "token_enc" TEXT;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "token_hashes" JSONB;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "group_name" VARCHAR(255);
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "mqtt_host" VARCHAR(253);
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "server_url" VARCHAR(512);
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "rotated_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "revoked" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "uses" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "last_used_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "last_node" VARCHAR(255);
ALTER TABLE "k8s_node_enrollments" ADD COLUMN IF NOT EXISTS "nodes" JSONB;
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "cluster_id" INTEGER;
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(40);
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "namespace" VARCHAR(253);
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "name" VARCHAR(253);
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "uid" VARCHAR(64);
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "resource_version" VARCHAR(32);
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "labels" JSONB;
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "owner_kind" VARCHAR(40);
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "owner_name" VARCHAR(253);
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "created" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "k8s_objects" ADD COLUMN IF NOT EXISTS "deleted_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "mysql_db_events" ADD COLUMN IF NOT EXISTS "replication" JSONB;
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
ALTER TABLE "network_devices" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "container_id" VARCHAR(64);
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "container_name" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "k8s_namespace" VARCHAR;
ALTER TABLE "network_events" ADD COLUMN IF NOT EXISTS "k8s_pod" VARCHAR;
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
ALTER TABLE "oracle_db_events" ADD COLUMN IF NOT EXISTS "replication" JSONB;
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
ALTER TABLE "org_sites" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "org_sites" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "org_sites" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "org_sites" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "organizations" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "organizations" ADD COLUMN IF NOT EXISTS "slug" VARCHAR(64);
ALTER TABLE "organizations" ADD COLUMN IF NOT EXISTS "settings" JSONB;
ALTER TABLE "organizations" ADD COLUMN IF NOT EXISTS "is_default" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "organizations" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR;
ALTER TABLE "organizations" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "organizations" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "os_family" VARCHAR(16);
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "benchmark" VARCHAR(64);
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "score" FLOAT;
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "passed" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "failed" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "unknown" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "not_applicable" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "results" JSONB;
ALTER TABLE "os_compliance_results" ADD COLUMN IF NOT EXISTS "collected_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "agent_ip" VARCHAR(64);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "identity_category" VARCHAR(16);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "action" VARCHAR(64);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "outcome" VARCHAR(16) DEFAULT 'success' NOT NULL;
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16) DEFAULT 'info' NOT NULL;
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "computer" VARCHAR(255);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "service" VARCHAR(64);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "subject_user" VARCHAR(255);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "target_user" VARCHAR(255);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "target_group" VARCHAR(255);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "target_object" TEXT;
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "source_ip" VARCHAR(64);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR(128);
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "process_pid" INTEGER;
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "pam_events" ADD COLUMN IF NOT EXISTS "ingested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "host" VARCHAR(255);
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "taken_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "os" VARCHAR(255);
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "findings" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "facts" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "sudoers" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "ssh_keys" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "logins" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "faillock" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "config_hashes" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "config_errors" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "diff" JSONB;
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR(32);
ALTER TABLE "pam_inventory" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "os_family" VARCHAR(16);
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "os_name" VARCHAR(255);
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "os_version" VARCHAR(64);
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "os_build" VARCHAR(64);
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "installed_count" INTEGER;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "pending_total" INTEGER;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "pending_security" INTEGER;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "pending_critical" INTEGER;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "last_install_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "reboot_pending" BOOLEAN;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "reboot_since" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "kernel_running" VARCHAR(128);
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "kernel_installed" VARCHAR(128);
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "scanned_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "received_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR(32);
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "patch_inventory" ADD COLUMN IF NOT EXISTS "errors" JSONB;
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "item_id" VARCHAR(128);
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "title" VARCHAR(300);
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16);
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "date" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "source" VARCHAR(80);
ALTER TABLE "patch_items" ADD COLUMN IF NOT EXISTS "extra" JSONB;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "name" VARCHAR(200);
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "scope" JSONB;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "params" JSONB;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "concurrency" INTEGER DEFAULT 5 NOT NULL;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "stop_after_failures" INTEGER DEFAULT 3 NOT NULL;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "start_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "window_end" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "schedule_id" INTEGER;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'queued' NOT NULL;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "counts" JSONB;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "alerted" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_job_batches" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "batch_id" INTEGER;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "agent_job_id" VARCHAR(64);
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(200);
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "os" VARCHAR(16);
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'queued' NOT NULL;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "phase" VARCHAR(32);
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "params" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "progress" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "steps" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "result" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "reboot" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "os_before" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "os_after" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "log" TEXT;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "alerts" JSONB;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "attempts" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "sent_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "reboot_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "back_online_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "last_event_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_jobs" ADD COLUMN IF NOT EXISTS "last_poll_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "name" VARCHAR(200);
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "scope" JSONB;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "params" JSONB;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "frequency" VARCHAR(8) DEFAULT 'weekly' NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "weekdays" JSONB;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "window_start" VARCHAR(5) DEFAULT '02:00' NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "window_minutes" INTEGER DEFAULT 180 NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "timezone" VARCHAR(64) DEFAULT 'UTC' NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "concurrency" INTEGER DEFAULT 5 NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "stop_after_failures" INTEGER DEFAULT 3 NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "next_run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "last_run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "last_batch_id" INTEGER;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "last_result" TEXT;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "patch_schedules" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "postgres_db_events" ADD COLUMN IF NOT EXISTS "replication" JSONB;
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
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "container_id" VARCHAR(64);
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "container_name" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "k8s_namespace" VARCHAR;
ALTER TABLE "process_events" ADD COLUMN IF NOT EXISTS "k8s_pod" VARCHAR;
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
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "actor" VARCHAR(255);
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "target" JSONB;
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "target_label" VARCHAR(512);
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "reason" TEXT;
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "result" VARCHAR(16) DEFAULT 'pending' NOT NULL;
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "summary" TEXT;
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "response_actions" ADD COLUMN IF NOT EXISTS "trace_id" BIGINT;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "auto_block_bots" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "bot_threshold" INTEGER DEFAULT 20 NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "window_minutes" INTEGER DEFAULT 60 NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "raise_alert" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "response_policy" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(8) DEFAULT 'process' NOT NULL;
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "process_name" VARCHAR(255);
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "pid" INTEGER;
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "ip" VARCHAR(64);
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "hours" INTEGER DEFAULT 24 NOT NULL;
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "live" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "live_error" TEXT;
ALTER TABLE "response_traces" ADD COLUMN IF NOT EXISTS "data" JSONB;
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "name" VARCHAR(80);
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "permissions" JSONB;
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "is_builtin" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "builtin_key" VARCHAR(32);
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "tier" VARCHAR(16) DEFAULT 'view_only' NOT NULL;
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR;
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "roles" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "scheduled_reports" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "muted" BOOLEAN DEFAULT false;
ALTER TABLE "security_alerts" ADD COLUMN IF NOT EXISTS "allowlist_id" INTEGER;
ALTER TABLE "services_credentials" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "software_blocks" ADD COLUMN IF NOT EXISTS "match_name" BOOLEAN DEFAULT false NOT NULL;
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
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "public_key" TEXT;
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "fingerprint" VARCHAR(80);
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "key_type" VARCHAR(40);
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "bits" INTEGER;
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "comment" VARCHAR(255);
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "add_to_gateways" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "ssh_keys" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "syslog_sources" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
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
ALTER TABLE "threat_allowlist" ADD COLUMN IF NOT EXISTS "type" VARCHAR(8);
ALTER TABLE "threat_allowlist" ADD COLUMN IF NOT EXISTS "value" VARCHAR(2048);
ALTER TABLE "threat_allowlist" ADD COLUMN IF NOT EXISTS "note" TEXT;
ALTER TABLE "threat_allowlist" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "threat_allowlist" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "indicator_type" VARCHAR(8);
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "indicator_value" VARCHAR(2048);
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "verdict" VARCHAR(12);
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "score" INTEGER;
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "reason" TEXT;
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "target" VARCHAR(16);
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "target_ref" VARCHAR(64);
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "active" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "kept_by_admin" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "kept_by" VARCHAR(255);
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "released_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_blocks" ADD COLUMN IF NOT EXISTS "release_reason" TEXT;
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "timestamp" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(12) DEFAULT 'indicator' NOT NULL;
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "indicator_type" VARCHAR(8);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "indicator_value" VARCHAR(2048);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "verdict" VARCHAR(12);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "score" INTEGER;
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "rule_id" INTEGER;
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "rule_name" VARCHAR(255);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "event_type" VARCHAR(16);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "event_ref" VARCHAR(64);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "site" VARCHAR(255);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "entity" VARCHAR(512);
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "action" VARCHAR(32) DEFAULT 'seen' NOT NULL;
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "action_detail" TEXT;
ALTER TABLE "threat_hits" ADD COLUMN IF NOT EXISTS "event" JSONB;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "type" VARCHAR(8);
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "value" VARCHAR(2048);
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "verdict" VARCHAR(12) DEFAULT 'unknown' NOT NULL;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "score" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "categories" JSONB;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "tags" JSONB;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "malware_family" VARCHAR(255);
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "note" TEXT;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "threat_indicators" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "type" VARCHAR(8);
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "value" VARCHAR(2048);
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "source" VARCHAR(32);
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "verdict" VARCHAR(12) DEFAULT 'unknown' NOT NULL;
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "score" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "categories" JSONB;
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "malware_family" VARCHAR(255);
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "raw" JSONB;
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "looked_up_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_lookups" ADD COLUMN IF NOT EXISTS "expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "dry_run" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "block_malicious" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "block_suspicious" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "min_score" INTEGER DEFAULT 70 NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "types" JSONB;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "scope_waf" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "scope_endpoints" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "endpoint_direction" VARCHAR(8) DEFAULT 'both' NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "scope_email" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "sources" JSONB;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "exceptions" JSONB;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "unblock_on_clean" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "raise_alerts" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "threat_policy" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "event_type" VARCHAR(16);
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "conditions" JSONB;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "window" JSONB;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "actions" JSONB;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "priority" INTEGER DEFAULT 100 NOT NULL;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "dry_run" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "scope" JSONB;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "hits" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "last_hit_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "threat_rules" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "source_id" VARCHAR(32);
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "url" VARCHAR(1024);
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "config" JSONB;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "credentials_enc" TEXT;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "credential_hint" VARCHAR(16);
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "schedule_minutes" INTEGER DEFAULT 60 NOT NULL;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "last_run" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "last_ok" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "last_test_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "last_test_ok" BOOLEAN;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "indicators_count" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "threat_sources" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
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
ALTER TABLE "user_scopes" ADD COLUMN IF NOT EXISTS "user_id" INTEGER;
ALTER TABLE "user_scopes" ADD COLUMN IF NOT EXISTS "role_id" INTEGER;
ALTER TABLE "user_scopes" ADD COLUMN IF NOT EXISTS "scope_kind" VARCHAR(16) DEFAULT 'all' NOT NULL;
ALTER TABLE "user_scopes" ADD COLUMN IF NOT EXISTS "scope_ids" JSONB;
ALTER TABLE "user_scopes" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR;
ALTER TABLE "user_scopes" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "name" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "email" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "password" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "role" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "two_fa_enabled" BOOLEAN DEFAULT false;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "two_fa_secret" VARCHAR;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "is_active" BOOLEAN DEFAULT true;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "timezone" VARCHAR(64);
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "scan_id" BIGINT;
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "check_id" VARCHAR(32);
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "position" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "label" VARCHAR(160);
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16);
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "reason" TEXT;
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "worst_severity" VARCHAR(12);
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "finding_count" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "targets" JSONB;
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "probes" JSONB;
ALTER TABLE "vapt_checks" ADD COLUMN IF NOT EXISTS "requests" INTEGER DEFAULT 0 NOT NULL;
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
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "scan_id" BIGINT;
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "check_id" VARCHAR(32);
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "caption" VARCHAR(300);
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "url" TEXT;
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "png" BYTEA;
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "width" INTEGER;
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "height" INTEGER;
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "note" TEXT;
ALTER TABLE "vapt_screenshots" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "config_enc" TEXT;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "config_summary" JSONB;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "routes" JSONB;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "dns" JSONB;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "auto_connect" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "desired" VARCHAR(8) DEFAULT 'down' NOT NULL;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'disconnected' NOT NULL;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "state_since" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "last_fix" TEXT;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "last_status" JSONB;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "assigned_ip" VARCHAR(64);
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "endpoint" VARCHAR(255);
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "last_connected_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "last_test_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "last_test" JSONB;
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "vpn_connections" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "vpn_events" ADD COLUMN IF NOT EXISTS "connection_id" INTEGER;
ALTER TABLE "vpn_events" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "vpn_events" ADD COLUMN IF NOT EXISTS "level" VARCHAR(8) DEFAULT 'info' NOT NULL;
ALTER TABLE "vpn_events" ADD COLUMN IF NOT EXISTS "event" VARCHAR(40);
ALTER TABLE "vpn_events" ADD COLUMN IF NOT EXISTS "detail" TEXT;
ALTER TABLE "vpn_events" ADD COLUMN IF NOT EXISTS "actor" VARCHAR(255);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(8) DEFAULT 'user' NOT NULL;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "protocol" VARCHAR(16);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "cn" VARCHAR(64);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "cert_serial" BIGINT;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "cert_not_after" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "public_key" VARCHAR(64);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "assigned_ip" VARCHAR(32);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "secret_enc" TEXT;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "downloaded_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "downloaded_by" VARCHAR(255);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(128);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "enroll_token_hash" VARCHAR(64);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "revoked_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "revoked_by" VARCHAR(255);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "connected" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "endpoint" VARCHAR(255);
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "last_handshake" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "connected_since" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "rx_bytes" BIGINT;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "tx_bytes" BIGINT;
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "vpn_profiles" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "protocol" VARCHAR(16) DEFAULT 'openvpn' NOT NULL;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "port" INTEGER DEFAULT 1194 NOT NULL;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "subnet" VARCHAR(32) DEFAULT '10.88.0.0/24' NOT NULL;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "server_ip" VARCHAR(32);
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "public_endpoint" VARCHAR(255);
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "push_routes" JSONB;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "dns" JSONB;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "full_access" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'stopped' NOT NULL;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "state_since" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "last_fix" TEXT;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "last_status" JSONB;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "secrets_enc" TEXT;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "summary" JSONB;
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "vpn_server" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "vpn_server_events" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL;
ALTER TABLE "vpn_server_events" ADD COLUMN IF NOT EXISTS "level" VARCHAR(8) DEFAULT 'info' NOT NULL;
ALTER TABLE "vpn_server_events" ADD COLUMN IF NOT EXISTS "event" VARCHAR(40);
ALTER TABLE "vpn_server_events" ADD COLUMN IF NOT EXISTS "profile_id" INTEGER;
ALTER TABLE "vpn_server_events" ADD COLUMN IF NOT EXISTS "detail" TEXT;
ALTER TABLE "vpn_server_events" ADD COLUMN IF NOT EXISTS "actor" VARCHAR(255);
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "summary" TEXT;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "published" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "cvss" FLOAT;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "cvss_vector" VARCHAR(200);
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "cvss_version" VARCHAR(8);
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "cvss_source" VARCHAR(16);
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "cwe" JSONB;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "references" JSONB;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "epss" FLOAT;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "epss_percentile" FLOAT;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "epss_date" DATE;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "kev" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "kev_added" DATE;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "kev_due" DATE;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "kev_ransomware" BOOLEAN;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "kev_name" VARCHAR(255);
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "nvd_checked_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "epss_checked_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_cve_cache" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "agent_name" VARCHAR(255);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "cve" VARCHAR(64);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "product" VARCHAR(255);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "packages" VARCHAR(512);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "installed_version" VARCHAR(255);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "fixed_version" VARCHAR(255);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "fix_ref" VARCHAR(128);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "advisory" VARCHAR(128);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "source" VARCHAR(16);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "confidence" VARCHAR(8) DEFAULT 'high' NOT NULL;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "cvss" FLOAT;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "cvss_vector" VARCHAR(200);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "vendor_severity" VARCHAR(32);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "severity" VARCHAR(16) DEFAULT 'unknown' NOT NULL;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "epss" FLOAT;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "epss_percentile" FLOAT;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "kev" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "kev_due" DATE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'open' NOT NULL;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "first_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "last_seen" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "fixed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "accepted_by" VARCHAR(255);
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "accepted_reason" TEXT;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "accepted_until" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "accepted_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "kev_alerted_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "new_alerted_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_findings" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "os_family" VARCHAR(16);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "os_id" VARCHAR(64);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "os_version" VARCHAR(64);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "os_name" VARCHAR(255);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "os_build" VARCHAR(64);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "os_facts" JSONB;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "pkg_format" VARCHAR(16);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "items" JSONB;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "advisories" JSONB;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "item_count" INTEGER;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "items_hash" VARCHAR(64);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "matched_hash" VARCHAR(64);
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "scanned_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "received_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "changed_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "matched_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "match_summary" JSONB;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "errors" JSONB;
ALTER TABLE "vuln_inventory" ADD COLUMN IF NOT EXISTS "agent_version" VARCHAR(32);
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "nvd_api_key_enc" TEXT;
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "nvd_api_key_hint" VARCHAR(16);
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "msrc_months" INTEGER DEFAULT 6 NOT NULL;
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "rematch_hours" INTEGER DEFAULT 24 NOT NULL;
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "sources" JSONB;
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "custom_mappings" JSONB;
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "status" JSONB;
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "sync_requested_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "vuln_settings" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "vuln_source_cache" ADD COLUMN IF NOT EXISTS "data" JSONB;
ALTER TABLE "vuln_source_cache" ADD COLUMN IF NOT EXISTS "modified" VARCHAR(64);
ALTER TABLE "vuln_source_cache" ADD COLUMN IF NOT EXISTS "fetched_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "name" VARCHAR(80);
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "description" TEXT;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "servers" JSONB;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "lb_method" VARCHAR(16) DEFAULT 'round_robin' NOT NULL;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "host_header" VARCHAR(16) DEFAULT 'client' NOT NULL;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "host_header_value" VARCHAR(255);
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "verify_origin_cert" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "sni_name" VARCHAR(255);
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "health" JSONB;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "max_fails" INTEGER DEFAULT 3 NOT NULL;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "fail_timeout_s" INTEGER DEFAULT 30 NOT NULL;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "connect_timeout_s" INTEGER DEFAULT 5 NOT NULL;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "read_timeout_s" INTEGER DEFAULT 60 NOT NULL;
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_backend_groups" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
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
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "group_id" INTEGER;
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "nlb_ocid" VARCHAR(255);
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "display_name" VARCHAR(120);
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "state" VARCHAR(20);
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "public_ip" VARCHAR(64);
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "subnet_id" VARCHAR(255);
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "backends" JSONB;
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "work_request_id" VARCHAR(255);
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_cloud_lbs" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "mode" VARCHAR(16) DEFAULT 'manual' NOT NULL;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "group_id" INTEGER;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "gateway_id" INTEGER;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "gateway_name" VARCHAR(120);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "display_name" VARCHAR(120);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "state" VARCHAR(20) DEFAULT 'running' NOT NULL;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "step" VARCHAR(32);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "phase" VARCHAR(32);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "instance_ocid" VARCHAR(255);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "instance_state" VARCHAR(32);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "private_ip" VARCHAR(64);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "public_ip" VARCHAR(64);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "shape" VARCHAR(80);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "ocpus" FLOAT;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "memory_gb" FLOAT;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "boot_volume_gb" INTEGER;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "availability_domain" VARCHAR(120);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "subnet_id" VARCHAR(255);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "image_id" VARCHAR(255);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "assign_public_ip" BOOLEAN;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "ssh_key_ids" JSONB;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "lb_backend" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "setup_args" JSONB;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "control_url" VARCHAR(500);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "bootstrap_sha256" VARCHAR(64);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "bootstrap_expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "bootstrap_used_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "bootstrap_enc" TEXT;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "bootstrap_key_sha256" VARCHAR(64);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "bootstrap_key_expires_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "steps" JSONB;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "attempts" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "work_request_id" VARCHAR(255);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "step_started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "next_run_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "autoscale" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "pool" VARCHAR(16);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "pool_state" JSONB;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "provider" VARCHAR(16);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "cm_account_id" INTEGER;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "provider_spec" JSONB;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "provider_state" JSONB;
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_cloud_nodes" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "provider_id" INTEGER;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "zone" VARCHAR(255);
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "changes" JSONB;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16) DEFAULT 'applied' NOT NULL;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "applied_by" VARCHAR(255);
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "applied_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "reverted_by" VARCHAR(255);
ALTER TABLE "waf_dns_changes" ADD COLUMN IF NOT EXISTS "reverted_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "host_id" INTEGER;
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "name" VARCHAR(255);
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "record_type" VARCHAR(8);
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "ttl" VARCHAR(12);
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "proxied" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "status" VARCHAR(24);
ALTER TABLE "waf_dns_checks" ADD COLUMN IF NOT EXISTS "answer" JSONB;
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
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "src_city" VARCHAR(80);
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "src_asn" INTEGER;
ALTER TABLE "waf_events" ADD COLUMN IF NOT EXISTS "src_asn_org" VARCHAR(160);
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
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "ha_router_id" INTEGER DEFAULT 51 NOT NULL;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "ha_interface" VARCHAR(32);
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "dns_provider_id" INTEGER;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "front_door" VARCHAR(16);
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "cloud" JSONB;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "dns_failover" JSONB;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "dns_state" JSONB;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "lb_pair" JSONB;
ALTER TABLE "waf_gateway_groups" ADD COLUMN IF NOT EXISTS "scaling" JSONB;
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
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "drain" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "standby" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "role" VARCHAR(8);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "load" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "ha" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "origin_health" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "origin_traffic" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "pending_commands" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "command_results" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "served_manifest" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "served_manifest_version" VARCHAR(32);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "serving" JSONB;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "serving_version" VARCHAR(32);
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "serving_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_gateways" ADD COLUMN IF NOT EXISTS "connectivity" JSONB;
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
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "ts" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "gateway_id" INTEGER;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "cpu_pct" FLOAT;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "mem_pct" FLOAT;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "mem_used_mb" FLOAT;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "mem_total_mb" FLOAT;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "connections" INTEGER;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "rps" FLOAT;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "requests" INTEGER;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "load1" FLOAT;
ALTER TABLE "waf_node_metrics" ADD COLUMN IF NOT EXISTS "interval_s" FLOAT;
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
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "health" JSONB;
ALTER TABLE "waf_pools" ADD COLUMN IF NOT EXISTS "backend_group_id" INTEGER;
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
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "group_id" INTEGER;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "group_name" VARCHAR(120);
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "direction" VARCHAR(8);
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "kind" VARCHAR(16);
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "trigger" VARCHAR(16);
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "state" VARCHAR(16) DEFAULT 'running' NOT NULL;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "step" VARCHAR(32);
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "count" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "nodes_before" INTEGER;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "nodes_target" INTEGER;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "reasons" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "metrics" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "job_ids" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "gateway_ids" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "gateway_names" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "drain" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "mirrored" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "advice" TEXT;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "steps" JSONB;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "error" TEXT;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "step_started_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_scaling_actions" ADD COLUMN IF NOT EXISTS "finished_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "group_id" INTEGER;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "enabled" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "mode" VARCHAR(16) DEFAULT 'recommend' NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "paused" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "paused_reason" TEXT;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "paused_by" VARCHAR(255);
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "paused_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "min_nodes" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "max_nodes" INTEGER DEFAULT 4 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "metrics" JSONB;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "out_window_min" INTEGER DEFAULT 5 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "in_window_min" INTEGER DEFAULT 15 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "step_out" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "step_in" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "cooldown_out_min" INTEGER DEFAULT 5 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "cooldown_in_min" INTEGER DEFAULT 15 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "schedules" JSONB;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "timezone" VARCHAR(64) DEFAULT 'UTC' NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "max_changes_per_hour" INTEGER DEFAULT 4 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "protect_manual" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "scale_in_scope" VARCHAR(16) DEFAULT 'autoscaled' NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "scale_in_pick" VARCHAR(16) DEFAULT 'newest' NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "drain_timeout_s" INTEGER DEFAULT 300 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "drain_connections" INTEGER DEFAULT 1 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "account_id" INTEGER;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "warm_pool" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "last_eval_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "last_evaluation" JSONB;
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "created_by" VARCHAR(255);
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "created_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_scaling_policies" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_site_deploy_state" ADD COLUMN IF NOT EXISTS "status" VARCHAR(16);
ALTER TABLE "waf_site_deploy_state" ADD COLUMN IF NOT EXISTS "status_since" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_site_deploy_state" ADD COLUMN IF NOT EXISTS "bad_since" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "waf_site_deploy_state" ADD COLUMN IF NOT EXISTS "detail" JSONB;
ALTER TABLE "waf_site_deploy_state" ADD COLUMN IF NOT EXISTS "checked_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "org_id" INTEGER;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "name" VARCHAR(120);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "hostname" VARCHAR(255);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "upstream" VARCHAR(255);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "mode" VARCHAR(16) DEFAULT 'monitor' NOT NULL;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "tls" BOOLEAN DEFAULT true NOT NULL;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "owner" VARCHAR(120);
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "notes" TEXT;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "cache_enabled" BOOLEAN DEFAULT false NOT NULL;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "cache_ttl_s" INTEGER DEFAULT 3600 NOT NULL;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "cache_extensions" JSONB;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "cache_generation" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_sites" ADD COLUMN IF NOT EXISTS "cache_purged_at" TIMESTAMP WITH TIME ZONE;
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
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "served_waf" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "served_origin" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "served_cache" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_hit" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_miss" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_expired" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_revalidated" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_bypass" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_stale" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_dynamic" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "cache_none" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "bytes_cached" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "origin_requests" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "origin_failed" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "origin_bytes" BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "uct_n" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "uct_sum" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "uht_n" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "uht_sum" FLOAT DEFAULT 0.0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "pageviews" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "visits" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "html_2xx" INTEGER DEFAULT 0 NOT NULL;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "dims" JSONB;
ALTER TABLE "waf_traffic_rollups" ADD COLUMN IF NOT EXISTS "endpoints" JSONB;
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
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "build" VARCHAR(16);
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "label" VARCHAR(128);
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "latest_ubr" INTEGER;
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "latest_kb" VARCHAR(32);
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "released_at" TIMESTAMP WITH TIME ZONE;
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "note" VARCHAR(255);
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "updated_by" VARCHAR(255);
ALTER TABLE "windows_builds" ADD COLUMN IF NOT EXISTS "updated_at" TIMESTAMP WITH TIME ZONE DEFAULT now();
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
    PERFORM create_hypertable('os_compliance_results', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('ad_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('pam_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('entra_signins', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('entra_audit', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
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
    PERFORM create_hypertable('apm_forms_reports', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('db_replication_samples', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('waf_traffic_rollups', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('waf_gateway_logs', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('waf_dns_checks', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('waf_node_metrics', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('cloud_metrics', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('cloud_events', 'timestamp', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('cloud_flows', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('k8s_events', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('k8s_metrics', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('container_stats', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
    PERFORM create_hypertable('container_events', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
  END IF;
END $$;

COMMIT;

-- ---------------------------------------------------------------------------------------------
-- 428 index(es), built OUTSIDE the transaction above with CREATE INDEX CONCURRENTLY:
-- reads and writes continue while a large table is indexed. Run this file with psql (it uses
-- \gset / \if / \gexec) and WITHOUT -1 / --single-transaction. Safe to run again: existing
-- indexes are skipped, and an index an interrupted run left INVALID is dropped and built again.
-- ---------------------------------------------------------------------------------------------
SET maintenance_work_mem = '256MB';
SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') AS gl_ts \gset
SELECT format('DROP INDEX CONCURRENTLY IF EXISTS %I', c.relname) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE NOT i.indisvalid AND c.relnamespace = current_schema()::regnamespace AND c.relname IN ('ix_auth_events_ts', 'ix_file_events_ts', 'ix_network_events_ts', 'ix_network_events_dst_ip_ts', 'ix_process_events_ts', 'ix_process_events_agent_pid_ts', 'ix_process_events_name_agent_ts', 'ix_usb_events_ts', 'ix_capacity_events_ts', 'ix_postgres_db_ev_agent_svc_ts', 'ix_postgres_db_ev_agent_ts', 'ix_postgres_db_ev_ts', 'ix_mysql_db_ev_agent_svc_ts', 'ix_mysql_db_ev_agent_ts', 'ix_mysql_db_ev_ts', 'ix_oracle_db_ev_agent_svc_ts', 'ix_oracle_db_ev_agent_ts', 'ix_oracle_db_ev_ts', 'ix_redis_db_ev_agent_svc_ts', 'ix_redis_db_ev_agent_ts', 'ix_redis_db_ev_ts', 'ix_mongo_db_ev_agent_svc_ts', 'ix_mongo_db_ev_agent_ts', 'ix_mongo_db_ev_ts', 'ix_web_server_ev_agent_svc_ts', 'ix_web_server_ev_agent_ts', 'ix_web_server_ev_ts', 'ix_appserver_ev_agent_svc_ts', 'ix_appserver_ev_agent_ts', 'ix_appserver_ev_ts', 'ix_fly_ev_agent_svc_ts', 'ix_fly_ev_agent_ts', 'ix_fly_ev_ts', 'ix_ad_events_event_id_ts', 'ix_entra_signins_conn_ts', 'ix_entra_audit_conn_ts', 'ix_cloud_metrics_metric_ts', 'ix_cloud_metrics_acct_metric_ts', 'ix_cloud_events_acct_ts', 'ix_cloud_flows_acct_ts', 'ix_cloud_costs_by_day', 'ix_cloud_costs_acct_day', 'ix_cloud_resources_acct_type', 'ix_cloud_findings_acct_status', 'ix_k8s_events_ts', 'ix_k8s_metrics_ts', 'ix_waf_node_metrics_ts', 'ix_apm_forms_reports_ts', 'ix_apm_workflow_snapshots_taken', 'ix_security_alerts_last_seen', 'ix_threat_hits_rule_entity_ts', 'ix_audit_logs_action_created', 'ix_patch_items_agent_kind', 'ix_compliance_deviations_asset', 'ix_auth_events_agent_ts', 'ix_file_events_agent_ts', 'ix_network_events_agent_ts', 'ix_process_events_agent_ts', 'ix_usb_events_agent_ts', 'ix_capacity_agent_ts', 'ix_security_alerts_agent_last', 'ix_security_alerts_severity', 'ix_fw_events_ts', 'ix_fw_events_src_ts', 'ix_fw_events_action_ts', 'ix_device_metrics_dev_ts', 'ix_process_events_container_ts', 'ix_network_events_container_ts', 'uq_security_alerts_dedupe', 'ix_acme_challenges_cert_id', 'ix_ad_events_agent_name', 'ix_ad_events_cat_ts', 'ix_ad_events_domain_ts', 'ix_ad_events_target_ts', 'ix_ad_events_timestamp', 'ix_ad_inventory_agent_name', 'ix_ad_inventory_domain', 'ix_ad_inventory_domain_taken', 'ix_ad_objects_domain_name', 'ix_ad_objects_inv_kind', 'ix_agent_enrollments_agent_name', 'ix_agent_enrollments_org_id', 'ix_agent_enrollments_token_hash', 'ix_agent_groups_org_id', 'ix_agent_groups_site_id', 'ix_agent_releases_os', 'ix_agent_releases_os_version', 'ix_agent_update_batches_state', 'ix_agent_update_jobs_agent_name', 'ix_agent_update_jobs_batch_id', 'ix_agent_update_jobs_state', 'ix_agents_k8s_cluster', 'ix_agents_org_id', 'ix_agents_site_id', 'ix_agents_status', 'ix_ai_block_events_agent_name', 'ix_ai_block_events_provider_name', 'ix_ai_block_events_timestamp', 'ix_ai_flows_agent_name', 'ix_ai_flows_last_seen', 'ix_ai_flows_provider_name', 'ix_ai_flows_status', 'ix_ai_provider_ips_ip', 'ix_ai_provider_ips_last_seen', 'ix_ai_provider_ips_provider_name', 'ix_alert_routing_rules_org_id', 'ix_apm_config_changes_agent_name', 'ix_apm_config_changes_created_at', 'ix_apm_db_live_svc_ts', 'ix_apm_db_live_ts', 'ix_apm_db_stmt_digest', 'ix_apm_db_stmt_svc_ts', 'ix_apm_db_stmt_ts', 'ix_apm_forms_agent_ts', 'ix_apm_gw_req_ip_ts', 'ix_apm_gw_req_rid', 'ix_apm_gw_req_ts', 'ix_apm_plans_created_at', 'ix_apm_plans_plan_key', 'ix_apm_evidence_agent_comp_ts', 'ix_apm_evidence_rid', 'ix_apm_evidence_ts', 'ix_apm_web_req_agent_ts', 'ix_apm_web_req_ip_ts', 'ix_apm_web_req_rid', 'ix_apm_web_req_ts', 'ix_apm_web_roll_agent_ts', 'ix_apm_web_roll_site_ts', 'ix_apm_web_roll_ts', 'ix_apm_workflow_settings_agent_name', 'ix_apm_workflow_snap_target_ts', 'ix_appserver_events_agent_name', 'ix_appserver_events_backend', 'ix_appserver_events_health_status', 'ix_appserver_events_id', 'ix_appserver_events_server', 'ix_appserver_events_server_state', 'ix_appserver_events_service_name', 'ix_appserver_events_severity', 'ix_appserver_events_target_name', 'ix_assets_agent_name', 'ix_assets_asset_class', 'ix_assets_owner', 'ix_audit_logs_action', 'ix_audit_logs_actor_email', 'ix_audit_logs_actor_id', 'ix_audit_logs_created_at', 'ix_audit_logs_org_id', 'ix_audit_logs_target_id', 'ix_auth_events_agent_name', 'ix_auth_events_id', 'ix_av_connectors_org_id', 'ix_av_detections_agent_name', 'ix_av_detections_connector_id', 'ix_av_detections_hash', 'ix_av_detections_host', 'ix_av_detections_ts', 'ix_av_host_map_connector_id', 'ix_av_push_results_connector_id', 'ix_backup_runs_policy', 'ix_backup_runs_state', 'ix_blocked_ips_active', 'ix_blocked_ips_ip', 'ix_blocked_ips_org_id', 'ix_capacity_monitoring_events_agent_name', 'ix_capacity_monitoring_events_id', 'ix_channel_accounts_channel_type', 'ix_cloud_accounts_org_id', 'ix_cloud_costs_day', 'ix_cloud_events_account_ts', 'ix_cloud_events_eid', 'ix_cloud_events_ts', 'ix_cloud_findings_lookup', 'ix_cloud_flows_account_ts', 'ix_cloud_flows_src', 'ix_cloud_flows_ts', 'ix_cloud_metrics_lookup', 'ix_cloud_metrics_resource', 'ix_cloud_metrics_ts', 'ix_cloud_mon_accounts_org_id', 'ix_cloud_resources_lookup', 'ix_compliance_attestations_control_id', 'ix_compliance_controls_category', 'ix_compliance_controls_engine', 'ix_compliance_controls_source_code', 'ix_compliance_controls_verdict', 'ix_compliance_deviations_change', 'ix_compliance_deviations_control_id', 'ix_compliance_deviations_deviation_key', 'ix_compliance_deviations_run_id', 'ix_compliance_deviations_severity', 'ix_compliance_deviations_state', 'ix_compliance_report_runs_run_at', 'ix_container_events_cid_ts', 'ix_container_events_ts', 'ix_container_hosts_agent_name', 'ix_container_hosts_k8s_cluster', 'ix_container_stats_cid_ts', 'ix_container_stats_ts', 'ix_containers_agent_name', 'ix_containers_container_id', 'ix_containers_gone_at', 'ix_containers_k8s', 'ix_containers_state', 'ix_credential_storage_agent_name', 'ix_credential_storage_engine', 'ix_credential_storage_org_id', 'ix_dashboards_org_id', 'ix_dashboards_owner', 'ix_db_index_builds_name_started', 'ix_db_replication_pairs_org_id', 'ix_db_repl_samples_svc_ts', 'ix_db_repl_samples_ts', 'ix_desktop_software_agent_name', 'ix_device_configs_device_id', 'ix_device_configs_taken_at', 'ix_device_metrics_device_id', 'ix_device_metrics_timestamp', 'ix_dns_observations_agent_name', 'ix_dns_observations_ip', 'ix_dns_observations_last_seen', 'ix_email_connectors_kind', 'ix_email_connectors_org_id', 'ix_email_messages_connector', 'ix_email_messages_provider', 'ix_email_messages_qstate', 'ix_email_messages_queue', 'ix_email_messages_received', 'ix_email_messages_sender_domain', 'ix_email_messages_verdict_ts', 'ix_entra_audit_connector_id', 'ix_entra_audit_ts', 'ix_entra_connectors_org_id', 'ix_entra_inventory_connector_id', 'ix_entra_signins_connector_id', 'ix_entra_signins_ts', 'ix_entra_signins_upn_ts', 'ix_event_allowlist_hits_entry_id', 'ix_event_allowlist_hits_hour', 'ix_file_events_agent_name', 'ix_file_events_id', 'ix_firewall_events_action', 'ix_firewall_events_dst_ip', 'ix_firewall_events_event_type', 'ix_firewall_events_source_ip', 'ix_firewall_events_src_ip', 'ix_firewall_events_timestamp', 'ix_firewall_events_vendor', 'ix_fly_events_agent_name', 'ix_fly_events_backend', 'ix_fly_events_health_status', 'ix_fly_events_id', 'ix_fly_events_severity', 'ix_fly_events_target_name', 'ix_install_addresses_value', 'ix_ip_block_agent_state_agent_name', 'ix_ip_block_events_agent_name', 'ix_ip_block_events_block_ip', 'ix_ip_block_events_remote_ip', 'ix_ip_block_events_timestamp', 'ix_k8s_clusters_org_id', 'ix_k8s_events_cluster_ts', 'ix_k8s_events_obj', 'ix_k8s_events_uid', 'ix_k8s_metrics_lookup', 'ix_k8s_metrics_obj', 'ix_k8s_node_enrollments_cluster', 'ix_k8s_node_enrollments_org_id', 'ix_k8s_objects_lookup', 'ix_k8s_objects_name', 'ix_mongo_db_events_agent_name', 'ix_mongo_db_events_health_status', 'ix_mongo_db_events_id', 'ix_mongo_db_events_service_name', 'ix_mongo_db_events_severity', 'ix_mongo_db_events_target_name', 'ix_mysql_db_events_agent_name', 'ix_mysql_db_events_health_status', 'ix_mysql_db_events_id', 'ix_mysql_db_events_service_name', 'ix_mysql_db_events_severity', 'ix_mysql_db_events_target_name', 'ix_network_devices_org_id', 'ix_network_events_agent_name', 'ix_network_events_id', 'ix_oracle_db_events_agent_name', 'ix_oracle_db_events_health_status', 'ix_oracle_db_events_id', 'ix_oracle_db_events_service_name', 'ix_oracle_db_events_severity', 'ix_oracle_db_events_target_name', 'ix_org_sites_org_id', 'ix_organizations_slug', 'ix_os_compliance_results_agent_name', 'ix_os_compliance_results_ts', 'ix_pam_events_agent_ts', 'ix_pam_events_cat_ts', 'ix_pam_events_timestamp', 'ix_pam_events_user_ts', 'ix_pam_inventory_agent_name', 'ix_pam_inventory_agent_taken', 'ix_patch_items_agent_name', 'ix_patch_items_kind', 'ix_patch_items_severity', 'ix_patch_job_batches_kind', 'ix_patch_job_batches_schedule_id', 'ix_patch_job_batches_state', 'ix_patch_jobs_agent_job_id', 'ix_patch_jobs_agent_name', 'ix_patch_jobs_batch_id', 'ix_patch_jobs_state', 'ix_patch_schedules_next_run_at', 'ix_patch_status_asset_id', 'ix_patch_status_component_type', 'ix_patch_status_family', 'ix_patch_status_level', 'ix_postgres_db_events_agent_name', 'ix_postgres_db_events_health_status', 'ix_postgres_db_events_id', 'ix_postgres_db_events_service_name', 'ix_postgres_db_events_severity', 'ix_postgres_db_events_target_name', 'ix_process_events_agent_name', 'ix_process_events_id', 'ix_redis_db_events_agent_name', 'ix_redis_db_events_health_status', 'ix_redis_db_events_id', 'ix_redis_db_events_service_name', 'ix_redis_db_events_severity', 'ix_redis_db_events_target_name', 'ix_regulatory_sources_kind', 'ix_response_actions_agent_name', 'ix_response_actions_kind', 'ix_response_actions_ts', 'ix_response_traces_agent_name', 'ix_response_traces_created_at', 'ix_response_traces_ip', 'ix_response_traces_process_name', 'ix_roles_org_id', 'ix_scheduled_report_runs_schedule_id', 'ix_scheduled_report_runs_started_at', 'ix_scheduled_reports_org_id', 'ix_services_credentials_org_id', 'ix_software_block_events_agent_name', 'ix_software_block_events_rule_id', 'ix_software_block_events_timestamp', 'ix_software_blocks_active', 'ix_software_blocks_org_id', 'ix_software_blocks_sha256', 'ix_syslog_sources_ip', 'ix_syslog_sources_org_id', 'ix_syslog_sources_vendor', 'ix_threat_blocks_active', 'ix_threat_blocks_indicator', 'ix_threat_hits_agent_name', 'ix_threat_hits_indicator', 'ix_threat_hits_rule', 'ix_threat_hits_timestamp', 'ix_threat_indicators_expires', 'ix_threat_indicators_source', 'ix_threat_indicators_type_value', 'ix_threat_lookups_expires_at', 'ix_threat_lookups_key', 'ix_threat_sources_kind', 'ix_usb_events_agent_name', 'ix_usb_events_id', 'ix_user_dashboards_user_id', 'ix_user_scopes_user_id', 'ix_users_org_id', 'ix_vapt_checks_scan_id', 'ix_vapt_findings_fkey', 'ix_vapt_findings_scan_id', 'ix_vapt_findings_target_id', 'ix_vapt_scans_created_at', 'ix_vapt_scans_status', 'ix_vapt_scans_target_id', 'ix_vapt_screenshots_scan_id', 'ix_vapt_targets_hostname', 'ix_vapt_verifications_target_id', 'ix_vpn_connections_org_id', 'ix_vpn_events_conn_ts', 'ix_vpn_server_events_ts', 'ix_vuln_findings_agent_name', 'ix_vuln_findings_cve', 'ix_vuln_findings_kev', 'ix_vuln_findings_product', 'ix_vuln_findings_severity', 'ix_vuln_findings_state', 'ix_vuln_findings_state_sev', 'ix_waf_certificates_not_after', 'ix_waf_certificates_site_id', 'ix_waf_certificates_status', 'ix_waf_cloud_nodes_group', 'ix_waf_cloud_nodes_state', 'ix_waf_dns_changes_provider_id', 'ix_waf_dns_checks_name_ts', 'ix_waf_dns_checks_ts', 'ix_waf_events_rule_kind', 'ix_waf_events_site_id', 'ix_waf_events_src_ip', 'ix_waf_events_timestamp', 'ix_waf_gw_logs_gw_ts', 'ix_waf_gw_logs_ts', 'ix_waf_gateways_group_id', 'ix_waf_hosts_site_id', 'ix_waf_node_metrics_gw_ts', 'ix_waf_pools_site_id', 'ix_waf_redirects_site_id', 'ix_waf_routes_site_id', 'ix_waf_rules_site_id', 'ix_waf_scaling_actions_group', 'ix_waf_scaling_actions_state', 'ix_waf_sites_org_id', 'ix_waf_traffic_gw_site_ts', 'ix_waf_traffic_site_ts', 'ix_waf_traffic_ts', 'ix_waf_url_checks_host', 'ix_waf_url_checks_timestamp', 'ix_waf_url_checks_verdict', 'ix_web_inspect_config_agent_name', 'ix_web_inspect_config_server', 'ix_web_server_events_agent_name', 'ix_web_server_events_health_status', 'ix_web_server_events_id', 'ix_web_server_events_server', 'ix_web_server_events_service_name', 'ix_web_server_events_severity', 'ix_web_server_events_target_name') \gexec

-- auth_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'auth_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_auth_events_ts ON auth_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_auth_events_agent_ts ON auth_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_auth_events_agent_name ON auth_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_auth_events_id ON auth_events (id) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_auth_events_ts ON auth_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_auth_events_agent_ts ON auth_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_auth_events_agent_name ON auth_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_auth_events_id ON auth_events (id);
\endif

-- file_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'file_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_file_events_ts ON file_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_file_events_agent_ts ON file_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_file_events_agent_name ON file_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_file_events_id ON file_events (id) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_file_events_ts ON file_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_file_events_agent_ts ON file_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_file_events_agent_name ON file_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_file_events_id ON file_events (id);
\endif

-- network_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'network_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_network_events_ts ON network_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_network_events_dst_ip_ts ON network_events (network_dst_ip, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_network_events_agent_ts ON network_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_network_events_container_ts ON network_events (container_id, timestamp DESC) WITH (timescaledb.transaction_per_chunk) WHERE container_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_network_events_agent_name ON network_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_network_events_id ON network_events (id) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_network_events_ts ON network_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_network_events_dst_ip_ts ON network_events (network_dst_ip, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_network_events_agent_ts ON network_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_network_events_container_ts ON network_events (container_id, timestamp DESC) WHERE container_id IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_network_events_agent_name ON network_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_network_events_id ON network_events (id);
\endif

-- process_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'process_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_process_events_ts ON process_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_process_events_agent_pid_ts ON process_events (agent_name, process_pid, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_process_events_name_agent_ts ON process_events (process_name, agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_process_events_agent_ts ON process_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_process_events_container_ts ON process_events (container_id, timestamp DESC) WITH (timescaledb.transaction_per_chunk) WHERE container_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_process_events_agent_name ON process_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_process_events_id ON process_events (id) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_process_events_ts ON process_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_process_events_agent_pid_ts ON process_events (agent_name, process_pid, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_process_events_name_agent_ts ON process_events (process_name, agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_process_events_agent_ts ON process_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_process_events_container_ts ON process_events (container_id, timestamp DESC) WHERE container_id IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_process_events_agent_name ON process_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_process_events_id ON process_events (id);
\endif

-- usb_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'usb_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_usb_events_ts ON usb_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_usb_events_agent_ts ON usb_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_usb_events_agent_name ON usb_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_usb_events_id ON usb_events (id) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_usb_events_ts ON usb_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_usb_events_agent_ts ON usb_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_usb_events_agent_name ON usb_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_usb_events_id ON usb_events (id);
\endif

-- capacity_monitoring_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'capacity_monitoring_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_capacity_events_ts ON capacity_monitoring_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_capacity_agent_ts ON capacity_monitoring_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_capacity_monitoring_events_agent_name ON capacity_monitoring_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_capacity_monitoring_events_id ON capacity_monitoring_events (id) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_capacity_events_ts ON capacity_monitoring_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_capacity_agent_ts ON capacity_monitoring_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_capacity_monitoring_events_agent_name ON capacity_monitoring_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_capacity_monitoring_events_id ON capacity_monitoring_events (id);
\endif

-- postgres_db_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'postgres_db_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_postgres_db_ev_agent_svc_ts ON postgres_db_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_ev_agent_ts ON postgres_db_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_ev_ts ON postgres_db_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_agent_name ON postgres_db_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_health_status ON postgres_db_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_id ON postgres_db_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_service_name ON postgres_db_events (service_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_severity ON postgres_db_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_postgres_db_events_target_name ON postgres_db_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_ev_agent_svc_ts ON postgres_db_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_ev_agent_ts ON postgres_db_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_ev_ts ON postgres_db_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_events_agent_name ON postgres_db_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_events_health_status ON postgres_db_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_events_id ON postgres_db_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_events_service_name ON postgres_db_events (service_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_events_severity ON postgres_db_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_postgres_db_events_target_name ON postgres_db_events (target_name);
\endif

-- mysql_db_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'mysql_db_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_mysql_db_ev_agent_svc_ts ON mysql_db_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_ev_agent_ts ON mysql_db_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_ev_ts ON mysql_db_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_agent_name ON mysql_db_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_health_status ON mysql_db_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_id ON mysql_db_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_service_name ON mysql_db_events (service_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_severity ON mysql_db_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mysql_db_events_target_name ON mysql_db_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_ev_agent_svc_ts ON mysql_db_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_ev_agent_ts ON mysql_db_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_ev_ts ON mysql_db_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_events_agent_name ON mysql_db_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_events_health_status ON mysql_db_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_events_id ON mysql_db_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_events_service_name ON mysql_db_events (service_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_events_severity ON mysql_db_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mysql_db_events_target_name ON mysql_db_events (target_name);
\endif

-- oracle_db_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'oracle_db_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_oracle_db_ev_agent_svc_ts ON oracle_db_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_ev_agent_ts ON oracle_db_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_ev_ts ON oracle_db_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_agent_name ON oracle_db_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_health_status ON oracle_db_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_id ON oracle_db_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_service_name ON oracle_db_events (service_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_severity ON oracle_db_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_oracle_db_events_target_name ON oracle_db_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_ev_agent_svc_ts ON oracle_db_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_ev_agent_ts ON oracle_db_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_ev_ts ON oracle_db_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_events_agent_name ON oracle_db_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_events_health_status ON oracle_db_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_events_id ON oracle_db_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_events_service_name ON oracle_db_events (service_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_events_severity ON oracle_db_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_oracle_db_events_target_name ON oracle_db_events (target_name);
\endif

-- redis_db_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'redis_db_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_redis_db_ev_agent_svc_ts ON redis_db_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_ev_agent_ts ON redis_db_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_ev_ts ON redis_db_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_agent_name ON redis_db_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_health_status ON redis_db_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_id ON redis_db_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_service_name ON redis_db_events (service_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_severity ON redis_db_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_redis_db_events_target_name ON redis_db_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_ev_agent_svc_ts ON redis_db_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_ev_agent_ts ON redis_db_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_ev_ts ON redis_db_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_events_agent_name ON redis_db_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_events_health_status ON redis_db_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_events_id ON redis_db_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_events_service_name ON redis_db_events (service_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_events_severity ON redis_db_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_redis_db_events_target_name ON redis_db_events (target_name);
\endif

-- mongo_db_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'mongo_db_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_mongo_db_ev_agent_svc_ts ON mongo_db_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_ev_agent_ts ON mongo_db_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_ev_ts ON mongo_db_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_agent_name ON mongo_db_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_health_status ON mongo_db_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_id ON mongo_db_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_service_name ON mongo_db_events (service_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_severity ON mongo_db_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_mongo_db_events_target_name ON mongo_db_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_ev_agent_svc_ts ON mongo_db_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_ev_agent_ts ON mongo_db_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_ev_ts ON mongo_db_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_events_agent_name ON mongo_db_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_events_health_status ON mongo_db_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_events_id ON mongo_db_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_events_service_name ON mongo_db_events (service_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_events_severity ON mongo_db_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_mongo_db_events_target_name ON mongo_db_events (target_name);
\endif

-- web_server_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'web_server_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_web_server_ev_agent_svc_ts ON web_server_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_ev_agent_ts ON web_server_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_ev_ts ON web_server_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_events_agent_name ON web_server_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_events_health_status ON web_server_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_events_id ON web_server_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_events_server ON web_server_events (server) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_events_service_name ON web_server_events (service_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_events_severity ON web_server_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_web_server_events_target_name ON web_server_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_ev_agent_svc_ts ON web_server_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_ev_agent_ts ON web_server_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_ev_ts ON web_server_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_events_agent_name ON web_server_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_events_health_status ON web_server_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_events_id ON web_server_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_events_server ON web_server_events (server);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_events_service_name ON web_server_events (service_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_events_severity ON web_server_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_server_events_target_name ON web_server_events (target_name);
\endif

-- appserver_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'appserver_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_appserver_ev_agent_svc_ts ON appserver_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_ev_agent_ts ON appserver_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_ev_ts ON appserver_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_agent_name ON appserver_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_backend ON appserver_events (backend) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_health_status ON appserver_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_id ON appserver_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_server ON appserver_events (server) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_server_state ON appserver_events (server_state) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_service_name ON appserver_events (service_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_severity ON appserver_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_appserver_events_target_name ON appserver_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_ev_agent_svc_ts ON appserver_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_ev_agent_ts ON appserver_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_ev_ts ON appserver_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_agent_name ON appserver_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_backend ON appserver_events (backend);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_health_status ON appserver_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_id ON appserver_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_server ON appserver_events (server);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_server_state ON appserver_events (server_state);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_service_name ON appserver_events (service_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_severity ON appserver_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_appserver_events_target_name ON appserver_events (target_name);
\endif

-- fly_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'fly_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_fly_ev_agent_svc_ts ON fly_events (agent_name, service_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_ev_agent_ts ON fly_events (agent_name, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_ev_ts ON fly_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_events_agent_name ON fly_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_events_backend ON fly_events (backend) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_events_health_status ON fly_events (health_status) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_events_id ON fly_events (id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_events_severity ON fly_events (severity) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fly_events_target_name ON fly_events (target_name) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_ev_agent_svc_ts ON fly_events (agent_name, service_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_ev_agent_ts ON fly_events (agent_name, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_ev_ts ON fly_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_events_agent_name ON fly_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_events_backend ON fly_events (backend);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_events_health_status ON fly_events (health_status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_events_id ON fly_events (id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_events_severity ON fly_events (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fly_events_target_name ON fly_events (target_name);
\endif

-- ad_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'ad_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_ad_events_event_id_ts ON ad_events (event_id, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_ad_events_agent_name ON ad_events (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_ad_events_cat_ts ON ad_events (identity_category, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_ad_events_domain_ts ON ad_events (domain, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_ad_events_target_ts ON ad_events (target_user, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_ad_events_timestamp ON ad_events (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_events_event_id_ts ON ad_events (event_id, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_events_agent_name ON ad_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_events_cat_ts ON ad_events (identity_category, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_events_domain_ts ON ad_events (domain, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_events_target_ts ON ad_events (target_user, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_events_timestamp ON ad_events (timestamp);
\endif

-- entra_signins (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'entra_signins') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_entra_signins_conn_ts ON entra_signins (connector_id, ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_entra_signins_connector_id ON entra_signins (connector_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_entra_signins_ts ON entra_signins (ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_entra_signins_upn_ts ON entra_signins (user_principal_name, ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_signins_conn_ts ON entra_signins (connector_id, ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_signins_connector_id ON entra_signins (connector_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_signins_ts ON entra_signins (ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_signins_upn_ts ON entra_signins (user_principal_name, ts);
\endif

-- entra_audit (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'entra_audit') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_entra_audit_conn_ts ON entra_audit (connector_id, ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_entra_audit_connector_id ON entra_audit (connector_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_entra_audit_ts ON entra_audit (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_audit_conn_ts ON entra_audit (connector_id, ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_audit_connector_id ON entra_audit (connector_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_audit_ts ON entra_audit (ts);
\endif

-- cloud_metrics (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'cloud_metrics') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_cloud_metrics_metric_ts ON cloud_metrics (metric, ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_metrics_acct_metric_ts ON cloud_metrics (account_id, metric, ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_metrics_lookup ON cloud_metrics (provider, account_id, resource_type, metric, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_metrics_resource ON cloud_metrics (resource_id, metric, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_metrics_ts ON cloud_metrics (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_metrics_metric_ts ON cloud_metrics (metric, ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_metrics_acct_metric_ts ON cloud_metrics (account_id, metric, ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_metrics_lookup ON cloud_metrics (provider, account_id, resource_type, metric, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_metrics_resource ON cloud_metrics (resource_id, metric, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_metrics_ts ON cloud_metrics (ts);
\endif

-- cloud_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'cloud_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_cloud_events_acct_ts ON cloud_events (account_id, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_events_account_ts ON cloud_events (provider, account_id, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_events_eid ON cloud_events (provider, account_id, event_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_events_ts ON cloud_events (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_events_acct_ts ON cloud_events (account_id, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_events_account_ts ON cloud_events (provider, account_id, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_events_eid ON cloud_events (provider, account_id, event_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_events_ts ON cloud_events (timestamp);
\endif

-- cloud_flows (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'cloud_flows') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_cloud_flows_acct_ts ON cloud_flows (account_id, ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_flows_account_ts ON cloud_flows (provider, account_id, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_flows_src ON cloud_flows (src_resource, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_cloud_flows_ts ON cloud_flows (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_flows_acct_ts ON cloud_flows (account_id, ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_flows_account_ts ON cloud_flows (provider, account_id, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_flows_src ON cloud_flows (src_resource, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_flows_ts ON cloud_flows (ts);
\endif

-- cloud_costs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_costs_by_day ON cloud_costs (day);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_costs_acct_day ON cloud_costs (account_id, day);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_costs_day ON cloud_costs (provider, account_id, day);

-- cloud_resources
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_resources_acct_type ON cloud_resources (account_id, resource_type);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_resources_lookup ON cloud_resources (provider, account_id, resource_type, gone_at);

-- cloud_findings
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_findings_acct_status ON cloud_findings (account_id, status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_findings_lookup ON cloud_findings (provider, account_id, status, severity_num);

-- k8s_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'k8s_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_k8s_events_ts ON k8s_events (ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_k8s_events_cluster_ts ON k8s_events (cluster_id, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_k8s_events_obj ON k8s_events (cluster_id, kind, namespace, name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_k8s_events_uid ON k8s_events (cluster_id, uid) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_events_ts ON k8s_events (ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_events_cluster_ts ON k8s_events (cluster_id, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_events_obj ON k8s_events (cluster_id, kind, namespace, name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_events_uid ON k8s_events (cluster_id, uid);
\endif

-- k8s_metrics (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'k8s_metrics') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_k8s_metrics_ts ON k8s_metrics (ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_k8s_metrics_lookup ON k8s_metrics (cluster_id, scope, metric, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_k8s_metrics_obj ON k8s_metrics (cluster_id, namespace, name, ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_metrics_ts ON k8s_metrics (ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_metrics_lookup ON k8s_metrics (cluster_id, scope, metric, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_metrics_obj ON k8s_metrics (cluster_id, namespace, name, ts);
\endif

-- waf_node_metrics (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'waf_node_metrics') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_waf_node_metrics_ts ON waf_node_metrics (ts DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_waf_node_metrics_gw_ts ON waf_node_metrics (gateway_id, ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_node_metrics_ts ON waf_node_metrics (ts DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_node_metrics_gw_ts ON waf_node_metrics (gateway_id, ts);
\endif

-- apm_forms_reports (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'apm_forms_reports') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_apm_forms_reports_ts ON apm_forms_reports (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_forms_agent_ts ON apm_forms_reports (agent_name, timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_forms_reports_ts ON apm_forms_reports (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_forms_agent_ts ON apm_forms_reports (agent_name, timestamp);
\endif

-- apm_workflow_snapshots
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_workflow_snapshots_taken ON apm_workflow_snapshots (taken_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_workflow_snap_target_ts ON apm_workflow_snapshots (agent_name, scope, taken_at);

-- security_alerts
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_security_alerts_last_seen ON security_alerts (last_seen DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_security_alerts_agent_last ON security_alerts (agent_name, last_seen DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_security_alerts_severity ON security_alerts (severity DESC, last_seen DESC);
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_security_alerts_dedupe ON security_alerts (rule_id, agent_name, entity, first_seen);

-- threat_hits
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_hits_rule_entity_ts ON threat_hits (rule_id, entity, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_hits_agent_name ON threat_hits (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_hits_indicator ON threat_hits (indicator_type, indicator_value);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_hits_rule ON threat_hits (rule_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_hits_timestamp ON threat_hits (timestamp);

-- audit_logs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_action_created ON audit_logs (action, created_at DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_action ON audit_logs (action);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_actor_email ON audit_logs (actor_email);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_actor_id ON audit_logs (actor_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_created_at ON audit_logs (created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_org_id ON audit_logs (org_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_logs_target_id ON audit_logs (target_id);

-- patch_items
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_items_agent_kind ON patch_items (agent_name, kind);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_items_agent_name ON patch_items (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_items_kind ON patch_items (kind);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_items_severity ON patch_items (severity);

-- compliance_deviations
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_deviations_asset ON compliance_deviations (asset_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_deviations_change ON compliance_deviations (change);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_deviations_control_id ON compliance_deviations (control_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_deviations_deviation_key ON compliance_deviations (deviation_key);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_deviations_run_id ON compliance_deviations (run_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_deviations_severity ON compliance_deviations (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_deviations_state ON compliance_deviations (state);

-- firewall_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'firewall_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_fw_events_ts ON firewall_events (timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fw_events_src_ts ON firewall_events (src_ip, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_fw_events_action_ts ON firewall_events (action, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_firewall_events_action ON firewall_events (action) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_firewall_events_dst_ip ON firewall_events (dst_ip) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_firewall_events_event_type ON firewall_events (event_type) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_firewall_events_source_ip ON firewall_events (source_ip) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_firewall_events_src_ip ON firewall_events (src_ip) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_firewall_events_timestamp ON firewall_events (timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_firewall_events_vendor ON firewall_events (vendor) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fw_events_ts ON firewall_events (timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fw_events_src_ts ON firewall_events (src_ip, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_fw_events_action_ts ON firewall_events (action, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_firewall_events_action ON firewall_events (action);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_firewall_events_dst_ip ON firewall_events (dst_ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_firewall_events_event_type ON firewall_events (event_type);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_firewall_events_source_ip ON firewall_events (source_ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_firewall_events_src_ip ON firewall_events (src_ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_firewall_events_timestamp ON firewall_events (timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_firewall_events_vendor ON firewall_events (vendor);
\endif

-- device_metrics (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'device_metrics') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_device_metrics_dev_ts ON device_metrics (device_id, timestamp DESC) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_device_metrics_device_id ON device_metrics (device_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_device_metrics_timestamp ON device_metrics (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_device_metrics_dev_ts ON device_metrics (device_id, timestamp DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_device_metrics_device_id ON device_metrics (device_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_device_metrics_timestamp ON device_metrics (timestamp);
\endif

-- acme_challenges
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_acme_challenges_cert_id ON acme_challenges (cert_id);

-- ad_inventory
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_inventory_agent_name ON ad_inventory (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_inventory_domain ON ad_inventory (domain);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_inventory_domain_taken ON ad_inventory (domain, taken_at);

-- ad_objects_snapshot
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_objects_domain_name ON ad_objects_snapshot (domain, kind, name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ad_objects_inv_kind ON ad_objects_snapshot (inventory_id, kind);

-- agent_enrollments
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_enrollments_agent_name ON agent_enrollments (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_enrollments_org_id ON agent_enrollments (org_id);
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_enrollments_token_hash ON agent_enrollments (token_hash);

-- agent_groups
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_groups_org_id ON agent_groups (org_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_groups_site_id ON agent_groups (site_id);

-- agent_releases
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_releases_os ON agent_releases (os);
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_releases_os_version ON agent_releases (os, version);

-- agent_update_batches
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_update_batches_state ON agent_update_batches (state);

-- agent_update_jobs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_update_jobs_agent_name ON agent_update_jobs (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_update_jobs_batch_id ON agent_update_jobs (batch_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_update_jobs_state ON agent_update_jobs (state);

-- agents
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agents_k8s_cluster ON agents (k8s_cluster);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agents_org_id ON agents (org_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agents_site_id ON agents (site_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agents_status ON agents (status);

-- ai_block_events
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_block_events_agent_name ON ai_block_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_block_events_provider_name ON ai_block_events (provider_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_block_events_timestamp ON ai_block_events (timestamp);

-- ai_flows
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_flows_agent_name ON ai_flows (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_flows_last_seen ON ai_flows (last_seen);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_flows_provider_name ON ai_flows (provider_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_flows_status ON ai_flows (status);

-- ai_provider_ips
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_provider_ips_ip ON ai_provider_ips (ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_provider_ips_last_seen ON ai_provider_ips (last_seen);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ai_provider_ips_provider_name ON ai_provider_ips (provider_name);

-- alert_routing_rules
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_alert_routing_rules_org_id ON alert_routing_rules (org_id);

-- apm_config_changes
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_config_changes_agent_name ON apm_config_changes (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_config_changes_created_at ON apm_config_changes (created_at);

-- apm_db_live (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'apm_db_live') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_apm_db_live_svc_ts ON apm_db_live (agent_name, service_name, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_db_live_ts ON apm_db_live (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_db_live_svc_ts ON apm_db_live (agent_name, service_name, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_db_live_ts ON apm_db_live (timestamp);
\endif

-- apm_db_statements (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'apm_db_statements') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_apm_db_stmt_digest ON apm_db_statements (digest) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_db_stmt_svc_ts ON apm_db_statements (agent_name, service_name, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_db_stmt_ts ON apm_db_statements (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_db_stmt_digest ON apm_db_statements (digest);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_db_stmt_svc_ts ON apm_db_statements (agent_name, service_name, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_db_stmt_ts ON apm_db_statements (timestamp);
\endif

-- apm_gateway_requests (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'apm_gateway_requests') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_apm_gw_req_ip_ts ON apm_gateway_requests (client_ip, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_gw_req_rid ON apm_gateway_requests (request_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_gw_req_ts ON apm_gateway_requests (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_gw_req_ip_ts ON apm_gateway_requests (client_ip, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_gw_req_rid ON apm_gateway_requests (request_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_gw_req_ts ON apm_gateway_requests (timestamp);
\endif

-- apm_plans
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_plans_created_at ON apm_plans (created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_plans_plan_key ON apm_plans (plan_key);

-- apm_request_evidence (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'apm_request_evidence') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_apm_evidence_agent_comp_ts ON apm_request_evidence (agent_name, component, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_evidence_rid ON apm_request_evidence (request_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_evidence_ts ON apm_request_evidence (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_evidence_agent_comp_ts ON apm_request_evidence (agent_name, component, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_evidence_rid ON apm_request_evidence (request_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_evidence_ts ON apm_request_evidence (ts);
\endif

-- apm_web_requests (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'apm_web_requests') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_apm_web_req_agent_ts ON apm_web_requests (agent_name, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_web_req_ip_ts ON apm_web_requests (client_ip, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_web_req_rid ON apm_web_requests (request_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_web_req_ts ON apm_web_requests (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_web_req_agent_ts ON apm_web_requests (agent_name, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_web_req_ip_ts ON apm_web_requests (client_ip, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_web_req_rid ON apm_web_requests (request_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_web_req_ts ON apm_web_requests (timestamp);
\endif

-- apm_web_rollups (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'apm_web_rollups') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_apm_web_roll_agent_ts ON apm_web_rollups (agent_name, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_web_roll_site_ts ON apm_web_rollups (site, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_apm_web_roll_ts ON apm_web_rollups (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_web_roll_agent_ts ON apm_web_rollups (agent_name, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_web_roll_site_ts ON apm_web_rollups (site, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_web_roll_ts ON apm_web_rollups (timestamp);
\endif

-- apm_workflow_settings
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_apm_workflow_settings_agent_name ON apm_workflow_settings (agent_name);

-- assets
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_assets_agent_name ON assets (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_assets_asset_class ON assets (asset_class);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_assets_owner ON assets (owner);

-- av_connectors
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_connectors_org_id ON av_connectors (org_id);

-- av_detections
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_detections_agent_name ON av_detections (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_detections_connector_id ON av_detections (connector_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_detections_hash ON av_detections (hash);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_detections_host ON av_detections (host);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_detections_ts ON av_detections (ts);

-- av_host_map
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_host_map_connector_id ON av_host_map (connector_id);

-- av_push_results
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_av_push_results_connector_id ON av_push_results (connector_id);

-- backup_runs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_backup_runs_policy ON backup_runs (policy_id, created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_backup_runs_state ON backup_runs (state);

-- blocked_ips
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_blocked_ips_active ON blocked_ips (active);
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_blocked_ips_ip ON blocked_ips (ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_blocked_ips_org_id ON blocked_ips (org_id);

-- channel_accounts
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_channel_accounts_channel_type ON channel_accounts (channel_type);

-- cloud_accounts
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_accounts_org_id ON cloud_accounts (org_id);

-- cloud_mon_accounts
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_cloud_mon_accounts_org_id ON cloud_mon_accounts (org_id);

-- compliance_attestations
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_attestations_control_id ON compliance_attestations (control_id);

-- compliance_controls
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_controls_category ON compliance_controls (category);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_controls_engine ON compliance_controls (engine);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_controls_source_code ON compliance_controls (source_code);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_controls_verdict ON compliance_controls (verdict);

-- compliance_report_runs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_compliance_report_runs_run_at ON compliance_report_runs (run_at);

-- container_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'container_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_container_events_cid_ts ON container_events (agent_name, container_id, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_container_events_ts ON container_events (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_container_events_cid_ts ON container_events (agent_name, container_id, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_container_events_ts ON container_events (ts);
\endif

-- container_hosts
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_container_hosts_agent_name ON container_hosts (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_container_hosts_k8s_cluster ON container_hosts (k8s_cluster);

-- container_stats (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'container_stats') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_container_stats_cid_ts ON container_stats (agent_name, container_id, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_container_stats_ts ON container_stats (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_container_stats_cid_ts ON container_stats (agent_name, container_id, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_container_stats_ts ON container_stats (ts);
\endif

-- containers
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_containers_agent_name ON containers (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_containers_container_id ON containers (container_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_containers_gone_at ON containers (gone_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_containers_k8s ON containers (k8s_cluster, k8s_namespace, k8s_pod);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_containers_state ON containers (state);

-- credential_storage
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_credential_storage_agent_name ON credential_storage (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_credential_storage_engine ON credential_storage (engine);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_credential_storage_org_id ON credential_storage (org_id);

-- dashboards
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_dashboards_org_id ON dashboards (org_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_dashboards_owner ON dashboards (owner, shared);

-- db_index_builds
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_db_index_builds_name_started ON db_index_builds (index_name, started_at);

-- db_replication_pairs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_db_replication_pairs_org_id ON db_replication_pairs (org_id);

-- db_replication_samples (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'db_replication_samples') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_db_repl_samples_svc_ts ON db_replication_samples (agent_name, service_name, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_db_repl_samples_ts ON db_replication_samples (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_db_repl_samples_svc_ts ON db_replication_samples (agent_name, service_name, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_db_repl_samples_ts ON db_replication_samples (timestamp);
\endif

-- desktop_software
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_desktop_software_agent_name ON desktop_software (agent_name);

-- device_configs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_device_configs_device_id ON device_configs (device_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_device_configs_taken_at ON device_configs (taken_at);

-- dns_observations
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_dns_observations_agent_name ON dns_observations (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_dns_observations_ip ON dns_observations (ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_dns_observations_last_seen ON dns_observations (last_seen);

-- email_connectors
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_connectors_kind ON email_connectors (kind);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_connectors_org_id ON email_connectors (org_id);

-- email_messages (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'email_messages') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_email_messages_connector ON email_messages (connector_id, received_at) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_email_messages_provider ON email_messages (connector_id, provider_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_email_messages_qstate ON email_messages (quarantine_state) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_email_messages_queue ON email_messages (queue_id) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_email_messages_received ON email_messages (received_at) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_email_messages_sender_domain ON email_messages (sender_domain) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_email_messages_verdict_ts ON email_messages (verdict, received_at) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_messages_connector ON email_messages (connector_id, received_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_messages_provider ON email_messages (connector_id, provider_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_messages_qstate ON email_messages (quarantine_state);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_messages_queue ON email_messages (queue_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_messages_received ON email_messages (received_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_messages_sender_domain ON email_messages (sender_domain);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_email_messages_verdict_ts ON email_messages (verdict, received_at);
\endif

-- entra_connectors
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_connectors_org_id ON entra_connectors (org_id);

-- entra_inventory
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_entra_inventory_connector_id ON entra_inventory (connector_id);

-- event_allowlist_hits
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_event_allowlist_hits_entry_id ON event_allowlist_hits (entry_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_event_allowlist_hits_hour ON event_allowlist_hits (hour);

-- install_addresses
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_install_addresses_value ON install_addresses (value);

-- ip_block_agent_state
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_ip_block_agent_state_agent_name ON ip_block_agent_state (agent_name);

-- ip_block_events
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ip_block_events_agent_name ON ip_block_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ip_block_events_block_ip ON ip_block_events (block_ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ip_block_events_remote_ip ON ip_block_events (remote_ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ip_block_events_timestamp ON ip_block_events (timestamp);

-- k8s_clusters
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_clusters_org_id ON k8s_clusters (org_id);

-- k8s_node_enrollments
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_node_enrollments_cluster ON k8s_node_enrollments (cluster);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_node_enrollments_org_id ON k8s_node_enrollments (org_id);

-- k8s_objects
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_objects_lookup ON k8s_objects (cluster_id, kind, namespace, deleted_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_k8s_objects_name ON k8s_objects (cluster_id, kind, name);

-- network_devices
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_network_devices_org_id ON network_devices (org_id);

-- org_sites
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_org_sites_org_id ON org_sites (org_id);

-- organizations
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_organizations_slug ON organizations (slug);

-- os_compliance_results (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'os_compliance_results') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_os_compliance_results_agent_name ON os_compliance_results (agent_name) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_os_compliance_results_ts ON os_compliance_results (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_os_compliance_results_agent_name ON os_compliance_results (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_os_compliance_results_ts ON os_compliance_results (ts);
\endif

-- pam_events (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'pam_events') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_pam_events_agent_ts ON pam_events (agent_name, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_pam_events_cat_ts ON pam_events (identity_category, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_pam_events_timestamp ON pam_events (timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_pam_events_user_ts ON pam_events (target_user, timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_pam_events_agent_ts ON pam_events (agent_name, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_pam_events_cat_ts ON pam_events (identity_category, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_pam_events_timestamp ON pam_events (timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_pam_events_user_ts ON pam_events (target_user, timestamp);
\endif

-- pam_inventory
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_pam_inventory_agent_name ON pam_inventory (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_pam_inventory_agent_taken ON pam_inventory (agent_name, taken_at);

-- patch_job_batches
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_job_batches_kind ON patch_job_batches (kind);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_job_batches_schedule_id ON patch_job_batches (schedule_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_job_batches_state ON patch_job_batches (state);

-- patch_jobs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_jobs_agent_job_id ON patch_jobs (agent_job_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_jobs_agent_name ON patch_jobs (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_jobs_batch_id ON patch_jobs (batch_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_jobs_state ON patch_jobs (state);

-- patch_schedules
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_schedules_next_run_at ON patch_schedules (next_run_at);

-- patch_status
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_status_asset_id ON patch_status (asset_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_status_component_type ON patch_status (component_type);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_status_family ON patch_status (family);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_patch_status_level ON patch_status (level);

-- regulatory_sources
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_regulatory_sources_kind ON regulatory_sources (kind);

-- response_actions
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_response_actions_agent_name ON response_actions (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_response_actions_kind ON response_actions (kind);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_response_actions_ts ON response_actions (ts);

-- response_traces
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_response_traces_agent_name ON response_traces (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_response_traces_created_at ON response_traces (created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_response_traces_ip ON response_traces (ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_response_traces_process_name ON response_traces (process_name);

-- roles
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_roles_org_id ON roles (org_id);

-- scheduled_report_runs
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_scheduled_report_runs_schedule_id ON scheduled_report_runs (schedule_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_scheduled_report_runs_started_at ON scheduled_report_runs (started_at);

-- scheduled_reports
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_scheduled_reports_org_id ON scheduled_reports (org_id);

-- services_credentials
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_services_credentials_org_id ON services_credentials (org_id);

-- software_block_events
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_software_block_events_agent_name ON software_block_events (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_software_block_events_rule_id ON software_block_events (rule_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_software_block_events_timestamp ON software_block_events (timestamp);

-- software_blocks
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_software_blocks_active ON software_blocks (active);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_software_blocks_org_id ON software_blocks (org_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_software_blocks_sha256 ON software_blocks (sha256);

-- syslog_sources
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_syslog_sources_ip ON syslog_sources (ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_syslog_sources_org_id ON syslog_sources (org_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_syslog_sources_vendor ON syslog_sources (vendor);

-- threat_blocks
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_blocks_active ON threat_blocks (active);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_blocks_indicator ON threat_blocks (indicator_type, indicator_value);

-- threat_indicators
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_indicators_expires ON threat_indicators (expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_indicators_source ON threat_indicators (source);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_indicators_type_value ON threat_indicators (type, value);

-- threat_lookups
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_lookups_expires_at ON threat_lookups (expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_lookups_key ON threat_lookups (type, value, source);

-- threat_sources
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_threat_sources_kind ON threat_sources (kind);

-- user_dashboards
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_user_dashboards_user_id ON user_dashboards (user_id);

-- user_scopes
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ix_user_scopes_user_id ON user_scopes (user_id);

-- users
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_users_org_id ON users (org_id);

-- vapt_checks
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_checks_scan_id ON vapt_checks (scan_id);

-- vapt_findings
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_findings_fkey ON vapt_findings (fkey);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_findings_scan_id ON vapt_findings (scan_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_findings_target_id ON vapt_findings (target_id);

-- vapt_scans
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_scans_created_at ON vapt_scans (created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_scans_status ON vapt_scans (status);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_scans_target_id ON vapt_scans (target_id);

-- vapt_screenshots
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_screenshots_scan_id ON vapt_screenshots (scan_id);

-- vapt_targets
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_targets_hostname ON vapt_targets (hostname);

-- vapt_verifications
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vapt_verifications_target_id ON vapt_verifications (target_id);

-- vpn_connections
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vpn_connections_org_id ON vpn_connections (org_id);

-- vpn_events
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vpn_events_conn_ts ON vpn_events (connection_id, ts);

-- vpn_server_events
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vpn_server_events_ts ON vpn_server_events (ts);

-- vuln_findings
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_agent_name ON vuln_findings (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_cve ON vuln_findings (cve);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_kev ON vuln_findings (kev);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_product ON vuln_findings (product);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_severity ON vuln_findings (severity);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_state ON vuln_findings (state);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_state_sev ON vuln_findings (state, severity);

-- waf_certificates
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_certificates_not_after ON waf_certificates (not_after);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_certificates_site_id ON waf_certificates (site_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_certificates_status ON waf_certificates (status);

-- waf_cloud_nodes
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_cloud_nodes_group ON waf_cloud_nodes (group_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_cloud_nodes_state ON waf_cloud_nodes (state);

-- waf_dns_changes
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_dns_changes_provider_id ON waf_dns_changes (provider_id);

-- waf_dns_checks (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'waf_dns_checks') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_waf_dns_checks_name_ts ON waf_dns_checks (name, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_waf_dns_checks_ts ON waf_dns_checks (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_dns_checks_name_ts ON waf_dns_checks (name, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_dns_checks_ts ON waf_dns_checks (ts);
\endif

-- waf_events
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_events_rule_kind ON waf_events (rule_kind);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_events_site_id ON waf_events (site_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_events_src_ip ON waf_events (src_ip);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_events_timestamp ON waf_events (timestamp);

-- waf_gateway_logs (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'waf_gateway_logs') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_waf_gw_logs_gw_ts ON waf_gateway_logs (gateway_id, ts) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_waf_gw_logs_ts ON waf_gateway_logs (ts) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_gw_logs_gw_ts ON waf_gateway_logs (gateway_id, ts);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_gw_logs_ts ON waf_gateway_logs (ts);
\endif

-- waf_gateways
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_gateways_group_id ON waf_gateways (group_id);

-- waf_hosts
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_hosts_site_id ON waf_hosts (site_id);

-- waf_pools
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_pools_site_id ON waf_pools (site_id);

-- waf_redirects
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_redirects_site_id ON waf_redirects (site_id);

-- waf_routes
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_routes_site_id ON waf_routes (site_id);

-- waf_rules
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_rules_site_id ON waf_rules (site_id);

-- waf_scaling_actions
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_scaling_actions_group ON waf_scaling_actions (group_id, created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_scaling_actions_state ON waf_scaling_actions (state);

-- waf_sites
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_sites_org_id ON waf_sites (org_id);

-- waf_traffic_rollups (a hypertable on TimescaleDB installations)
\if :gl_ts
SELECT EXISTS (SELECT 1 FROM timescaledb_information.hypertables WHERE hypertable_name = 'waf_traffic_rollups') AS gl_h \gset
\else
\set gl_h false
\endif
\if :gl_h
CREATE INDEX IF NOT EXISTS ix_waf_traffic_gw_site_ts ON waf_traffic_rollups (gateway_id, site_id, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_waf_traffic_site_ts ON waf_traffic_rollups (site_id, timestamp) WITH (timescaledb.transaction_per_chunk);
CREATE INDEX IF NOT EXISTS ix_waf_traffic_ts ON waf_traffic_rollups (timestamp) WITH (timescaledb.transaction_per_chunk);
\else
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_traffic_gw_site_ts ON waf_traffic_rollups (gateway_id, site_id, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_traffic_site_ts ON waf_traffic_rollups (site_id, timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_traffic_ts ON waf_traffic_rollups (timestamp);
\endif

-- waf_url_checks
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_url_checks_host ON waf_url_checks (host);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_url_checks_timestamp ON waf_url_checks (timestamp);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_waf_url_checks_verdict ON waf_url_checks (verdict);

-- web_inspect_config
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_inspect_config_agent_name ON web_inspect_config (agent_name);
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_web_inspect_config_server ON web_inspect_config (server);
