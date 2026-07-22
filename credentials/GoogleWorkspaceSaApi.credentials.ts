import { ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * Credential for org-wide Google Workspace access via a service account with
 * domain-wide delegation. The buyer pastes their service-account JSON key once;
 * n8n stores it encrypted at rest. The node reads it with getCredentials() and
 * mints a per-mailbox token at run time — the key never appears in any workflow.
 *
 * Setup for the buyer:
 *  1. Create a GCP service account + JSON key; enable Gmail API + Admin SDK API.
 *  2. In the Google Admin console, authorise domain-wide delegation for the
 *     service account's client ID with scopes:
 *       https://www.googleapis.com/auth/gmail.readonly
 *       https://www.googleapis.com/auth/admin.directory.user.readonly
 */
export class GoogleWorkspaceSaApi implements ICredentialType {
	name = 'googleWorkspaceSaApi';

	displayName = 'Google Workspace Service Account API';

	documentationUrl = 'https://developers.google.com/workspace/guides/create-credentials';

	properties: INodeProperties[] = [
		{
			displayName: 'Service Account JSON Key',
			name: 'saKey',
			type: 'string',
			typeOptions: { password: true, rows: 6 },
			default: '',
			required: true,
			description:
				'Paste the full service-account JSON key (the file downloaded from Google Cloud). Stored encrypted; never leaves your n8n instance.',
		},
		{
			displayName: 'Admin Email',
			name: 'adminEmail',
			type: 'string',
			default: '',
			required: true,
			placeholder: 'admin@yourdomain.com',
			description:
				'A Google Workspace super-admin to impersonate for the Directory API (used only to list mailboxes).',
		},
	];
}
