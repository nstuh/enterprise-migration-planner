/**
 * ============================================================================
 * ENTERPRISE MIGRATION PLANNER — SERVERLESS GOOGLE DRIVE & BIGQUERY RECEIVER
 * ============================================================================
 * Deploy this script as a Google Apps Script Web App under YOUR Google account:
 *
 *   1. Open https://script.google.com -> "New Project"
 *   2. Paste this entire file into `Code.gs`
 *   3. (For BigQuery) In the left sidebar, click "Services (+)" -> select
 *      "BigQuery API" -> click "Add".
 *   4. Set your optional defaults below (`CONFIG`), or pass them dynamically
 *      from the app's Report Back modal.
 *   5. Click "Deploy" -> "New deployment" -> Select type: "Web app":
 *        - Description : Enterprise Migration Planner Receiver
 *        - Execute as  : Me (your Google Workspace / Cloud identity)
 *        - Who has access: Anyone (allows customer browsers/CLIs to submit
 *          without exposing your GCP credentials)
 *   6. Copy the generated `https://script.google.com/macros/s/.../exec` URL
 *      and paste it into the app's `DEFAULT_REPORT_BACK_WEBHOOK_URL` or the
 *      "Report Back" modal.
 * ============================================================================
 */

const CONFIG = {
  // Optional: Google Drive Folder ID where customer tenant folders are created.
  // Leave blank ("") to auto-create/use a root folder named `ROOT_FOLDER_NAME`.
  DEFAULT_DRIVE_FOLDER_ID: "",
  ROOT_FOLDER_NAME: "Enterprise Migration Discovery Reports",

  // Optional: Google Cloud Project ID & Dataset ID for BigQuery streaming.
  // Can also be supplied per-request from the app UI/CLI.
  DEFAULT_BQ_PROJECT_ID: "",
  DEFAULT_BQ_DATASET_ID: "migration_discovery",
  DEFAULT_BQ_LOCATION: "US",

  // Optional: Shared intake key. If set, requests must supply matching `intakeKey`.
  SHARED_INTAKE_KEY: ""
};

function doGet(e) {
  return _jsonResponse({
    ok: true,
    service: "Enterprise Migration Planner — Google Drive & BigQuery Relay",
    status: "READY",
    timestamp: new Date().toISOString()
  });
}

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return _jsonResponse({ ok: false, error: "Empty POST payload" });
    }

    const payload = JSON.parse(e.postData.contents);

    if (CONFIG.SHARED_INTAKE_KEY && payload.intakeKey !== CONFIG.SHARED_INTAKE_KEY) {
      return _jsonResponse({ ok: false, error: "Invalid intakeKey" });
    }

    const meta = payload.metadata || {};
    const assessmentId = meta.assessmentId || ("emp_" + new Date().getTime());
    const orgName = meta.organizationName || meta.defaultDomain || "Customer_Tenant";
    const domain = meta.defaultDomain || meta.tenantId || "tenant";
    const submittedAt = meta.submittedAtIso || new Date().toISOString();

    const enableDrive = payload.destinations ? payload.destinations.googleDrive !== false : true;
    const enableBigQuery = payload.destinations ? payload.destinations.bigQuery !== false : true;

    let driveResult = { uploaded: false, folderUrl: "", files: [] };
    if (enableDrive && payload.deliverables) {
      driveResult = _saveDeliverablesToDrive(payload, orgName, domain, assessmentId);
    }

    let bqResult = { streamed: false, message: "Skipped" };
    const bqProjectId = (meta.bqProjectId || CONFIG.DEFAULT_BQ_PROJECT_ID || "").trim();
    const bqDatasetId = (meta.bqDatasetId || CONFIG.DEFAULT_BQ_DATASET_ID || "migration_discovery").trim();

    if (enableBigQuery && bqProjectId) {
      bqResult = _streamToBigQuery(
        bqProjectId,
        bqDatasetId,
        payload,
        assessmentId,
        submittedAt,
        driveResult.folderUrl || ""
      );
    } else if (enableBigQuery && !bqProjectId) {
      bqResult = {
        streamed: false,
        message: "No BigQuery Project ID configured (set DEFAULT_BQ_PROJECT_ID in Code.gs or enter Project ID in the Report Back modal)."
      };
    }

    return _jsonResponse({
      ok: true,
      assessmentId: assessmentId,
      organizationName: orgName,
      defaultDomain: domain,
      submittedAt: submittedAt,
      drive: driveResult,
      bigquery: bqResult
    });
  } catch (err) {
    return _jsonResponse({
      ok: false,
      error: String(err && err.message ? err.message : err),
      stack: String(err && err.stack ? err.stack : "")
    });
  }
}

/**
 * Creates a customer-specific folder in Google Drive and writes all deliverables.
 */
function _saveDeliverablesToDrive(payload, orgName, domain, assessmentId) {
  const meta = payload.metadata || {};
  const folderId = (meta.driveFolderId || CONFIG.DEFAULT_DRIVE_FOLDER_ID || "").trim();

  let parentFolder;
  if (folderId) {
    parentFolder = DriveApp.getFolderById(folderId);
  } else {
    const iter = DriveApp.getFoldersByName(CONFIG.ROOT_FOLDER_NAME);
    parentFolder = iter.hasNext() ? iter.next() : DriveApp.createFolder(CONFIG.ROOT_FOLDER_NAME);
  }

  const stamp = new Date().toISOString().replace("T", " ").substring(0, 16) + " UTC";
  const safeOrg = String(orgName).replace(/[\\/:*?"<>|]/g, "_");
  const tenantFolderName = `${safeOrg} (${domain}) — ${stamp} [${assessmentId}]`;
  const tenantFolder = parentFolder.createFolder(tenantFolderName);

  const filesCreated = [];
  const deliv = payload.deliverables || {};

  const fileSpecs = [
    { key: "customerCsv", mime: MimeType.CSV },
    { key: "consultantCsv", mime: MimeType.CSV },
    { key: "userUsageCsv", mime: MimeType.CSV },
    { key: "groupsTeamsCsv", mime: MimeType.CSV },
    { key: "excelWorkbookXml", mime: "application/vnd.ms-excel" },
    { key: "executiveHtml", mime: MimeType.HTML },
    { key: "snapshotJson", mime: MimeType.PLAIN_TEXT },
    { key: "revocationHtml", mime: MimeType.HTML }
  ];

  fileSpecs.forEach(spec => {
    const item = deliv[spec.key];
    if (item && item.filename && item.content) {
      const blob = Utilities.newBlob(item.content, spec.mime, item.filename);
      const f = tenantFolder.createFile(blob);
      filesCreated.push({
        filename: item.filename,
        url: f.getUrl(),
        id: f.getId()
      });
    }
  });

  // Also write a human-readable submission cover sheet
  const summaryText = [
    "=== ENTERPRISE MIGRATION PLANNER — SUBMISSION RECEIPT ===",
    `Assessment ID     : ${assessmentId}`,
    `Submitted At      : ${meta.submittedAtIso || new Date().toISOString()}`,
    `Organization Name : ${orgName}`,
    `Default Domain    : ${domain}`,
    `Tenant ID         : ${meta.tenantId || "N/A"}`,
    `Submitted By      : ${meta.submittedBy || "Customer / Consultant"}`,
    `App Surface       : ${meta.appSurface || "Web/CLI"}`,
    `Consultant Notes  : ${meta.notes || "None"}`,
    "",
    `Files Saved (${filesCreated.length}):`,
    ...filesCreated.map((f, i) => `  ${i + 1}. ${f.filename} -> ${f.url}`)
  ].join("\n");

  tenantFolder.createFile("00_Submission_Cover_Sheet.txt", summaryText, MimeType.PLAIN_TEXT);

  return {
    uploaded: true,
    folderId: tenantFolder.getId(),
    folderName: tenantFolderName,
    folderUrl: tenantFolder.getUrl(),
    filesCount: filesCreated.length,
    files: filesCreated
  };
}

/**
 * Ensures the BigQuery dataset & 4 tables exist and streams the discovery rows.
 */
function _streamToBigQuery(projectId, datasetId, payload, assessmentId, submittedAt, driveFolderUrl) {
  if (typeof BigQuery === "undefined") {
    return {
      streamed: false,
      message: "BigQuery Advanced Service is not enabled in Apps Script. In script.google.com, click 'Services (+)' -> add 'BigQuery API'."
    };
  }

  _ensureBigQueryDatasetAndTables(projectId, datasetId);

  const bqRows = payload.bigqueryRows || {};
  const counts = {
    tenant_assessments: 0,
    checklist_responses: 0,
    migration_waves: 0,
    architecture_risks: 0
  };

  // 1. Summary row
  if (bqRows.assessmentSummary) {
    const summaryRow = Object.assign({}, bqRows.assessmentSummary, {
      assessment_id: assessmentId,
      submitted_at: submittedAt,
      drive_folder_url: driveFolderUrl || ""
    });
    _insertBigQueryRows(projectId, datasetId, "tenant_assessments", [summaryRow], assessmentId + "_summary");
    counts.tenant_assessments = 1;
  }

  // 2. Checklist rows
  if (Array.isArray(bqRows.checklistResponses) && bqRows.checklistResponses.length > 0) {
    const rows = bqRows.checklistResponses.map((r, idx) => Object.assign({}, r, {
      assessment_id: assessmentId,
      submitted_at: submittedAt
    }));
    _insertBigQueryRows(projectId, datasetId, "checklist_responses", rows, assessmentId + "_chk");
    counts.checklist_responses = rows.length;
  }

  // 3. Migration waves
  if (Array.isArray(bqRows.migrationWaves) && bqRows.migrationWaves.length > 0) {
    const rows = bqRows.migrationWaves.map((w, idx) => Object.assign({}, w, {
      assessment_id: assessmentId,
      submitted_at: submittedAt
    }));
    _insertBigQueryRows(projectId, datasetId, "migration_waves", rows, assessmentId + "_wave");
    counts.migration_waves = rows.length;
  }

  // 4. Architecture risks
  if (Array.isArray(bqRows.architectureRisks) && bqRows.architectureRisks.length > 0) {
    const rows = bqRows.architectureRisks.map((f, idx) => Object.assign({}, f, {
      assessment_id: assessmentId,
      submitted_at: submittedAt
    }));
    _insertBigQueryRows(projectId, datasetId, "architecture_risks", rows, assessmentId + "_risk");
    counts.architecture_risks = rows.length;
  }

  // 5. Per-User Usage Inventory
  if (Array.isArray(bqRows.userUsageInventory) && bqRows.userUsageInventory.length > 0) {
    const rows = bqRows.userUsageInventory.map((u, idx) => Object.assign({}, u, {
      assessment_id: assessmentId,
      submitted_at: submittedAt
    }));
    _insertBigQueryRows(projectId, datasetId, "user_usage_inventory", rows, assessmentId + "_user");
    counts.user_usage_inventory = rows.length;
  }

  // 6. Groups & Teams + Members Inventory
  if (Array.isArray(bqRows.groupsTeamsInventory) && bqRows.groupsTeamsInventory.length > 0) {
    const rows = bqRows.groupsTeamsInventory.map((g, idx) => Object.assign({}, g, {
      assessment_id: assessmentId,
      submitted_at: submittedAt
    }));
    _insertBigQueryRows(projectId, datasetId, "groups_teams_inventory", rows, assessmentId + "_grp");
    counts.groups_teams_inventory = rows.length;
  }

  return {
    streamed: true,
    projectId: projectId,
    datasetId: datasetId,
    tablesInserted: counts,
    message: `Streamed assessment ${assessmentId} into ${projectId}.${datasetId}`
  };
}

function _insertBigQueryRows(projectId, datasetId, tableId, rowObjects, prefix) {
  const request = {
    skipInvalidRows: true,
    ignoreUnknownValues: true,
    rows: rowObjects.map((r, i) => ({
      insertId: `${prefix}_${i}`,
      json: r
    }))
  };
  BigQuery.Tabledata.insertAll(request, projectId, datasetId, tableId);
}

function _ensureBigQueryDatasetAndTables(projectId, datasetId) {
  try {
    BigQuery.Datasets.get(projectId, datasetId);
  } catch (e) {
    BigQuery.Datasets.insert({
      datasetReference: { projectId: projectId, datasetId: datasetId },
      location: CONFIG.DEFAULT_BQ_LOCATION || "US"
    }, projectId);
  }

  const schemas = {
    tenant_assessments: [
      { name: "assessment_id", type: "STRING" },
      { name: "submitted_at", type: "TIMESTAMP" },
      { name: "tenant_id", type: "STRING" },
      { name: "organization_name", type: "STRING" },
      { name: "default_domain", type: "STRING" },
      { name: "submitted_by", type: "STRING" },
      { name: "app_surface", type: "STRING" },
      { name: "consultant_notes", type: "STRING" },
      { name: "active_users", type: "INTEGER" },
      { name: "paid_licenses", type: "INTEGER" },
      { name: "hybrid_ad_sync", type: "BOOLEAN" },
      { name: "total_mailboxes", type: "INTEGER" },
      { name: "total_mailbox_gb", type: "FLOAT" },
      { name: "mailboxes_over_25gb", type: "INTEGER" },
      { name: "total_onedrive_accounts", type: "INTEGER" },
      { name: "total_onedrive_gb", type: "FLOAT" },
      { name: "total_sharepoint_sites", type: "INTEGER" },
      { name: "total_sharepoint_gb", type: "FLOAT" },
      { name: "total_teams", type: "INTEGER" },
      { name: "total_team_messages", type: "INTEGER" },
      { name: "saml_apps_count", type: "INTEGER" },
      { name: "ca_policies_enabled", type: "INTEGER" },
      { name: "inferred_mailflow", type: "STRING" },
      { name: "email_total_eta", type: "STRING" },
      { name: "onedrive_total_eta", type: "STRING" },
      { name: "sharepoint_total_eta", type: "STRING" },
      { name: "teams_total_eta", type: "STRING" },
      { name: "drive_folder_url", type: "STRING" },
      { name: "raw_bundle_json", type: "STRING" }
    ],
    checklist_responses: [
      { name: "assessment_id", type: "STRING" },
      { name: "submitted_at", type: "TIMESTAMP" },
      { name: "tenant_id", type: "STRING" },
      { name: "organization_name", type: "STRING" },
      { name: "row_index", type: "INTEGER" },
      { name: "section", type: "STRING" },
      { name: "question", type: "STRING" },
      { name: "primary_answer", type: "STRING" },
      { name: "detailed_answer", type: "STRING" },
      { name: "additional_notes", type: "STRING" },
      { name: "discovery_source", type: "STRING" },
      { name: "graph_endpoint", type: "STRING" },
      { name: "gws_recommendation", type: "STRING" }
    ],
    migration_waves: [
      { name: "assessment_id", type: "STRING" },
      { name: "submitted_at", type: "TIMESTAMP" },
      { name: "tenant_id", type: "STRING" },
      { name: "organization_name", type: "STRING" },
      { name: "wave_id", type: "STRING" },
      { name: "workload", type: "STRING" },
      { name: "phase", type: "STRING" },
      { name: "resource_count", type: "INTEGER" },
      { name: "total_items", type: "INTEGER" },
      { name: "total_gb", type: "FLOAT" },
      { name: "full_eta", type: "STRING" },
      { name: "prestage_eta", type: "STRING" },
      { name: "delta_eta", type: "STRING" }
    ],
    architecture_risks: [
      { name: "assessment_id", type: "STRING" },
      { name: "submitted_at", type: "TIMESTAMP" },
      { name: "tenant_id", type: "STRING" },
      { name: "organization_name", type: "STRING" },
      { name: "severity", type: "STRING" },
      { name: "category", type: "STRING" },
      { name: "title", type: "STRING" },
      { name: "discovered_state", type: "STRING" },
      { name: "recommendation", type: "STRING" }
    ],
    user_usage_inventory: [
      { name: "assessment_id", type: "STRING" },
      { name: "submitted_at", type: "TIMESTAMP" },
      { name: "tenant_id", type: "STRING" },
      { name: "organization_name", type: "STRING" },
      { name: "user_principal_name", type: "STRING" },
      { name: "display_name", type: "STRING" },
      { name: "mail", type: "STRING" },
      { name: "department", type: "STRING" },
      { name: "account_status", type: "STRING" },
      { name: "sync_type", type: "STRING" },
      { name: "assigned_licenses", type: "STRING" },
      { name: "mfa_status", type: "STRING" },
      { name: "mailbox_storage_gb", type: "FLOAT" },
      { name: "mailbox_item_count", type: "INTEGER" },
      { name: "has_archive", type: "BOOLEAN" },
      { name: "onedrive_storage_gb", type: "FLOAT" },
      { name: "onedrive_file_count", type: "INTEGER" },
      { name: "total_storage_gb", type: "FLOAT" },
      { name: "groups_count", type: "INTEGER" },
      { name: "teams_count", type: "INTEGER" },
      { name: "member_of_groups", type: "STRING" }
    ],
    groups_teams_inventory: [
      { name: "assessment_id", type: "STRING" },
      { name: "submitted_at", type: "TIMESTAMP" },
      { name: "tenant_id", type: "STRING" },
      { name: "organization_name", type: "STRING" },
      { name: "group_id", type: "STRING" },
      { name: "display_name", type: "STRING" },
      { name: "mail", type: "STRING" },
      { name: "group_type", type: "STRING" },
      { name: "is_team", type: "BOOLEAN" },
      { name: "visibility", type: "STRING" },
      { name: "owners_count", type: "INTEGER" },
      { name: "owner_upns", type: "STRING" },
      { name: "members_count", type: "INTEGER" },
      { name: "external_members_count", type: "INTEGER" },
      { name: "member_upns", type: "STRING" },
      { name: "mailbox_storage_gb", type: "FLOAT" },
      { name: "mailbox_item_count", type: "INTEGER" },
      { name: "sharepoint_storage_gb", type: "FLOAT" },
      { name: "sharepoint_file_count", type: "INTEGER" },
      { name: "teams_standard_channels", type: "INTEGER" },
      { name: "teams_private_channels", type: "INTEGER" },
      { name: "teams_shared_channels", type: "INTEGER" },
      { name: "teams_message_count", type: "INTEGER" },
      { name: "usage_summary", type: "STRING" }
    ]
  };

  Object.keys(schemas).forEach(tableId => {
    try {
      BigQuery.Tables.get(projectId, datasetId, tableId);
    } catch (e) {
      BigQuery.Tables.insert({
        tableReference: { projectId: projectId, datasetId: datasetId, tableId: tableId },
        schema: { fields: schemas[tableId] }
      }, projectId, datasetId);
    }
  });
}

function _jsonResponse(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
