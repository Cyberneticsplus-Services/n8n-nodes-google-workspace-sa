import {
	IAuthenticateGeneric,
	ICredentialDataDecryptedObject,
	ICredentialTestRequest,
	ICredentialType,
	IDataObject,
	Icon,
	IHttpRequestHelper,
	INodeProperties,
} from 'n8n-workflow';
import * as crypto from 'crypto';

const ADMIN_SCOPE = 'https://www.googleapis.com/auth/admin.directory.user.readonly';

const b64url = (s: string | Buffer) =>
	Buffer.from(s).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Sign a domain-wide-delegation JWT for a subject, so the credential can mint an
// admin token and verify the service account + delegation actually work.
function signJwt(clientEmail: string, privateKey: string, subject: string, scope: string): string {
	const now = Math.floor(Date.now() / 1000);
	const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
	const claims = b64url(
		JSON.stringify({
			iss: clientEmail,
			sub: subject,
			scope,
			aud: 'https://oauth2.googleapis.com/token',
			iat: now,
			exp: now + 3600,
		}),
	);
	const input = `${header}.${claims}`;
	const sig = crypto
		.createSign('RSA-SHA256')
		.update(input)
		.sign(privateKey)
		.toString('base64')
		.replace(/\+/g, '-')
		.replace(/\//g, '_')
		.replace(/=+$/, '');
	return `${input}.${sig}`;
}

/**
 * Credential for org-wide Google Workspace access via a service account with
 * domain-wide delegation. The user pastes their service-account JSON key once;
 * n8n stores it encrypted. `preAuthentication` mints a short-lived admin token
 * so the credential's Test button can verify the key + delegation before use.
 *
 * Setup:
 *  1. Create a GCP service account + JSON key; enable Gmail API + Admin SDK API.
 *  2. In the Google Admin console, authorise domain-wide delegation for the
 *     service account's client ID with the scopes you need, e.g.:
 *       https://www.googleapis.com/auth/gmail.readonly
 *       https://www.googleapis.com/auth/admin.directory.user.readonly
 */
export class GoogleWorkspaceSaApi implements ICredentialType {
	name = 'googleWorkspaceSaApi';

	displayName = 'Google Workspace Service Account API';

	icon: Icon = { light: 'file:googleWorkspaceSa.light.svg', dark: 'file:googleWorkspaceSa.dark.svg' };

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
				'A Google Workspace super-admin to impersonate for the Directory API (used to verify the credential and to list mailboxes).',
		},
		// Populated at runtime by preAuthentication; hidden from the user.
		// `expirable: true` is REQUIRED for n8n to invoke preAuthentication (incl.
		// during the credential Test).
		{
			displayName: 'Session Token',
			name: 'sessionToken',
			type: 'hidden',
			typeOptions: { password: true, expirable: true },
			default: '',
		},
	];

	async preAuthentication(
		this: IHttpRequestHelper,
		credentials: ICredentialDataDecryptedObject,
	): Promise<IDataObject> {
		let sa: { client_email?: string; private_key?: string };
		try {
			sa = JSON.parse((credentials.saKey as string) ?? '');
		} catch {
			throw new Error('Service Account JSON Key is not valid JSON');
		}
		if (!sa.client_email || !sa.private_key) {
			throw new Error('Service Account key is missing client_email / private_key');
		}
		const jwt = signJwt(sa.client_email, sa.private_key, credentials.adminEmail as string, ADMIN_SCOPE);
		// Encode the body explicitly as a form string so the token exchange works
		// regardless of the request helper's object-body handling.
		const form = `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer')}&assertion=${encodeURIComponent(jwt)}`;
		const res = (await this.helpers.httpRequest({
			method: 'POST',
			url: 'https://oauth2.googleapis.com/token',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: form,
		})) as { access_token?: string };
		return { sessionToken: res.access_token ?? '' };
	}

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: {
			headers: {
				Authorization: '=Bearer {{$credentials.sessionToken}}',
			},
		},
	};

	test: ICredentialTestRequest = {
		request: {
			baseURL: 'https://admin.googleapis.com',
			url: '/admin/directory/v1/users',
			qs: { customer: 'my_customer', maxResults: 1 },
		},
	};
}
