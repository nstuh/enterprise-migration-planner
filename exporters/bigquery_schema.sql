-- ============================================================================
-- ENTERPRISE MIGRATION PLANNER — BIGQUERY SCHEMA DDL
-- ============================================================================
-- Note: The Google Apps Script Receiver (`google_apps_script_receiver.gs`)
-- automatically creates the `migration_discovery` dataset and all 4 tables on
-- first submission. You can also run this DDL manually in BigQuery Studio.
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS `migration_discovery`
OPTIONS(location = 'US');

CREATE TABLE IF NOT EXISTS `migration_discovery.tenant_assessments` (
  assessment_id STRING,
  submitted_at TIMESTAMP,
  tenant_id STRING,
  organization_name STRING,
  default_domain STRING,
  submitted_by STRING,
  app_surface STRING,
  consultant_notes STRING,
  active_users INT64,
  paid_licenses INT64,
  hybrid_ad_sync BOOL,
  total_mailboxes INT64,
  total_mailbox_gb FLOAT64,
  mailboxes_over_25gb INT64,
  total_onedrive_accounts INT64,
  total_onedrive_gb FLOAT64,
  total_sharepoint_sites INT64,
  total_sharepoint_gb FLOAT64,
  total_teams INT64,
  total_team_messages INT64,
  saml_apps_count INT64,
  ca_policies_enabled INT64,
  inferred_mailflow STRING,
  email_total_eta STRING,
  onedrive_total_eta STRING,
  sharepoint_total_eta STRING,
  teams_total_eta STRING,
  drive_folder_url STRING,
  raw_bundle_json STRING
);

CREATE TABLE IF NOT EXISTS `migration_discovery.checklist_responses` (
  assessment_id STRING,
  submitted_at TIMESTAMP,
  tenant_id STRING,
  organization_name STRING,
  row_index INT64,
  section STRING,
  question STRING,
  primary_answer STRING,
  detailed_answer STRING,
  additional_notes STRING,
  discovery_source STRING,
  graph_endpoint STRING,
  gws_recommendation STRING
);

CREATE TABLE IF NOT EXISTS `migration_discovery.migration_waves` (
  assessment_id STRING,
  submitted_at TIMESTAMP,
  tenant_id STRING,
  organization_name STRING,
  wave_id STRING,
  workload STRING,
  phase STRING,
  resource_count INT64,
  total_items INT64,
  total_gb FLOAT64,
  full_eta STRING,
  prestage_eta STRING,
  delta_eta STRING
);

CREATE TABLE IF NOT EXISTS `migration_discovery.architecture_risks` (
  assessment_id STRING,
  submitted_at TIMESTAMP,
  tenant_id STRING,
  organization_name STRING,
  severity STRING,
  category STRING,
  title STRING,
  discovered_state STRING,
  recommendation STRING
);

CREATE TABLE IF NOT EXISTS `migration_discovery.user_usage_inventory` (
  assessment_id STRING,
  submitted_at TIMESTAMP,
  tenant_id STRING,
  organization_name STRING,
  user_principal_name STRING,
  display_name STRING,
  mail STRING,
  department STRING,
  account_status STRING,
  sync_type STRING,
  assigned_licenses STRING,
  mfa_status STRING,
  mailbox_storage_gb FLOAT64,
  mailbox_item_count INT64,
  has_archive BOOL,
  onedrive_storage_gb FLOAT64,
  onedrive_file_count INT64,
  total_storage_gb FLOAT64,
  groups_count INT64,
  teams_count INT64,
  member_of_groups STRING
);

CREATE TABLE IF NOT EXISTS `migration_discovery.groups_teams_inventory` (
  assessment_id STRING,
  submitted_at TIMESTAMP,
  tenant_id STRING,
  organization_name STRING,
  group_id STRING,
  display_name STRING,
  mail STRING,
  group_type STRING,
  is_team BOOL,
  visibility STRING,
  owners_count INT64,
  owner_upns STRING,
  members_count INT64,
  external_members_count INT64,
  member_upns STRING,
  mailbox_storage_gb FLOAT64,
  mailbox_item_count INT64,
  sharepoint_storage_gb FLOAT64,
  sharepoint_file_count INT64,
  teams_standard_channels INT64,
  teams_private_channels INT64,
  teams_shared_channels INT64,
  teams_message_count INT64,
  usage_summary STRING
);
