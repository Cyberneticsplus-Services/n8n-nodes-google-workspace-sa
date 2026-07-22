import {
	IDataObject,
	IExecuteFunctions,
	ICredentialTestFunctions,
	ICredentialsDecrypted,
	INodeCredentialTestResult,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	IHttpRequestMethods,
	NodeOperationError,
} from 'n8n-workflow';
import * as crypto from 'crypto';

// ─────────────────────────────────────────────────────────────────────────────
// Auth — service-account JWT (RS256), impersonating a user via domain-wide
// delegation, with exponential backoff on 429 / 5xx. This is the whole point of
// the node: n8n's built-in Google credential is locked to ONE impersonation user,
// so it can't act as a different mailbox on each call. Here every operation mints
// a fresh token for exactly the user it targets.
// ─────────────────────────────────────────────────────────────────────────────

interface Sa {
	client_email: string;
	private_key: string;
}

const b64url = (s: string | Buffer) =>
	Buffer.from(s).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// Retry transient failures (429 + 5xx) with exponential backoff + jitter.
async function withRetry<T>(fn: () => Promise<T>, max = 5): Promise<T> {
	let attempt = 0;
	// eslint-disable-next-line no-constant-condition
	while (true) {
		try {
			return await fn();
		} catch (e: any) {
			const status = e.statusCode ?? e.httpCode ?? e.response?.statusCode;
			const retriable = status === 429 || (status >= 500 && status < 600);
			if (!retriable || attempt >= max) throw e;
			const backoff = Math.min(2 ** attempt * 500, 16000) + Math.floor(Math.random() * 400);
			attempt++;
			await sleep(backoff);
		}
	}
}

function parseSa(saKey: string): Sa {
	const sa = JSON.parse(saKey) as Sa;
	if (!sa.client_email || !sa.private_key) {
		// eslint-disable-next-line n8n-nodes-base/node-execute-block-wrong-error-thrown -- pure helper, no node context
		throw new Error('Service Account key is missing client_email / private_key');
	}
	return sa;
}

// Sign a domain-wide-delegation JWT. Pure (context-free) so both the run-time and
// the credential-test paths can reuse it.
function signJwt(sa: Sa, subject: string, scope: string): string {
	const now = Math.floor(Date.now() / 1000);
	const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
	const claims = b64url(
		JSON.stringify({
			iss: sa.client_email,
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
		.sign(sa.private_key)
		.toString('base64')
		.replace(/\+/g, '-')
		.replace(/\//g, '_')
		.replace(/=+$/, '');
	return `${input}.${sig}`;
}

// Run-time token mint (uses the execute context's httpRequest helper).
async function mintToken(ctx: IExecuteFunctions, sa: Sa, subject: string, scope: string): Promise<string> {
	const jwt = signJwt(sa, subject, scope);
	const res = (await withRetry(() =>
		ctx.helpers.httpRequest({
			method: 'POST',
			url: 'https://oauth2.googleapis.com/token',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt },
		}),
	)) as { access_token?: string; error?: string; error_description?: string };
	if (!res.access_token) {
		// eslint-disable-next-line n8n-nodes-base/node-execute-block-wrong-error-thrown -- pure helper, no node context
		throw new Error(`token error: ${res.error_description ?? res.error ?? 'no access_token returned'}`);
	}
	return res.access_token;
}

async function gReq(
	ctx: IExecuteFunctions,
	token: string,
	method: IHttpRequestMethods,
	url: string,
	qs?: IDataObject,
	body?: IDataObject,
): Promise<any> {
	return withRetry(() =>
		ctx.helpers.httpRequest({
			method,
			url,
			qs,
			body,
			json: true,
			headers: {
				Authorization: `Bearer ${token}`,
				...(body ? { 'Content-Type': 'application/json' } : {}),
			},
		}),
	);
}

const ADMIN_SCOPE = 'https://www.googleapis.com/auth/admin.directory.user.readonly';
const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly';
const ADMIN_BASE = 'https://admin.googleapis.com/admin/directory/v1';
const GMAIL_BASE = 'https://gmail.googleapis.com/gmail/v1';

// ─────────────────────────────────────────────────────────────────────────────
// The node
// ─────────────────────────────────────────────────────────────────────────────
export class GoogleWorkspaceSa implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'Google Workspace (Service Account)',
		name: 'googleWorkspaceSa',
		icon: 'file:googleWorkspaceSa.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["operation"] + ": " + $parameter["resource"]}}',
		description:
			'Call Gmail and Admin SDK APIs as any user in your Google Workspace domain, using a service account with domain-wide delegation. Impersonates a different mailbox on every call.',
		defaults: { name: 'Google Workspace (SA)' },
		inputs: ['main'],
		outputs: ['main'],
		credentials: [{ name: 'googleWorkspaceSaApi', required: true, testedBy: 'googleWorkspaceSaApiTest' }],
		properties: [
			{
				displayName: 'Resource',
				name: 'resource',
				type: 'options',
				noDataExpression: true,
				options: [
					{ name: 'User', value: 'user', description: 'Directory API — users in the domain' },
					{ name: 'Message', value: 'message', description: 'Gmail API — messages in a mailbox' },
					{ name: 'Custom API Call', value: 'custom', description: 'Any Google API endpoint as an impersonated user' },
				],
				default: 'user',
			},

			// ── User operations ──
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['user'] } },
				options: [
					{ name: 'List', value: 'list', action: 'List users in the domain' },
					{ name: 'Get', value: 'get', action: 'Get a user' },
				],
				default: 'list',
			},
			// ── Message operations ──
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['message'] } },
				options: [
					{ name: 'List', value: 'list', action: 'List messages in a mailbox' },
					{ name: 'Get', value: 'get', action: 'Get a message' },
					{ name: 'Get History', value: 'history', action: 'Get incremental mailbox history' },
				],
				default: 'list',
			},
			// ── Custom operation ──
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['custom'] } },
				options: [{ name: 'Make an API Call', value: 'call', action: 'Make an authenticated API call' }],
				default: 'call',
			},

			// ── Shared / per-op fields ──
			{
				displayName: 'Mailbox Email',
				name: 'userEmail',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'user@yourcompany.com',
				description: 'The mailbox to impersonate for this Gmail call (domain-wide delegation)',
				displayOptions: { show: { resource: ['message'] } },
			},
			{
				displayName: 'User Email or ID',
				name: 'userKey',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'user@yourcompany.com',
				description: 'The user to fetch from the Directory',
				displayOptions: { show: { resource: ['user'], operation: ['get'] } },
			},
			{
				displayName: 'Message ID',
				name: 'messageId',
				type: 'string',
				default: '',
				required: true,
				displayOptions: { show: { resource: ['message'], operation: ['get'] } },
			},
			{
				displayName: 'Format',
				name: 'format',
				type: 'options',
				options: [
					{ name: 'Full', value: 'full' },
					{ name: 'Metadata', value: 'metadata' },
					{ name: 'Minimal', value: 'minimal' },
					{ name: 'Raw', value: 'raw' },
				],
				default: 'full',
				displayOptions: { show: { resource: ['message'], operation: ['get'] } },
			},
			{
				displayName: 'Search Query',
				name: 'q',
				type: 'string',
				default: '',
				placeholder: '-in:sent -in:draft newer_than:1d',
				description: 'Gmail search query (same syntax as the Gmail search box)',
				displayOptions: { show: { resource: ['message'], operation: ['list'] } },
			},
			{
				displayName: 'Start History ID',
				name: 'startHistoryId',
				type: 'string',
				default: '',
				required: true,
				description: 'Only history records after this ID are returned',
				displayOptions: { show: { resource: ['message'], operation: ['history'] } },
			},
			{
				displayName: 'History Types',
				name: 'historyTypes',
				type: 'multiOptions',
				options: [
					{ name: 'Message Added', value: 'messageAdded' },
					{ name: 'Message Deleted', value: 'messageDeleted' },
					{ name: 'Label Added', value: 'labelAdded' },
					{ name: 'Label Removed', value: 'labelRemoved' },
				],
				default: ['messageAdded'],
				displayOptions: { show: { resource: ['message'], operation: ['history'] } },
			},
			{
				displayName: 'Return All',
				name: 'returnAll',
				type: 'boolean',
				default: false,
				description: 'Whether to return all results or only up to a given limit',
				displayOptions: { show: { resource: ['user', 'message'], operation: ['list'] } },
			},
			{
				displayName: 'Limit',
				name: 'limit',
				type: 'number',
				default: 50,
				typeOptions: { minValue: 1 },
				description: 'Max number of results to return',
				displayOptions: { show: { resource: ['user', 'message'], operation: ['list'], returnAll: [false] } },
			},

			// ── Custom API Call fields ──
			{
				displayName: 'Impersonate Email',
				name: 'customUser',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'user@yourcompany.com',
				description: 'User to impersonate. Use a super-admin for Admin SDK endpoints.',
				displayOptions: { show: { resource: ['custom'] } },
			},
			{
				displayName: 'Scope',
				name: 'customScope',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'https://www.googleapis.com/auth/gmail.readonly',
				description: 'Space-separated OAuth scope(s). Each must be authorised in domain-wide delegation.',
				displayOptions: { show: { resource: ['custom'] } },
			},
			{
				displayName: 'Method',
				name: 'customMethod',
				type: 'options',
				options: [
					{ name: 'DELETE', value: 'DELETE' },
					{ name: 'GET', value: 'GET' },
					{ name: 'PATCH', value: 'PATCH' },
					{ name: 'POST', value: 'POST' },
					{ name: 'PUT', value: 'PUT' },
				],
				default: 'GET',
				displayOptions: { show: { resource: ['custom'] } },
			},
			{
				displayName: 'URL',
				name: 'customUrl',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'https://gmail.googleapis.com/gmail/v1/users/me/labels',
				description: 'Full Google API URL',
				displayOptions: { show: { resource: ['custom'] } },
			},
			{
				displayName: 'Query Parameters (JSON)',
				name: 'customQuery',
				type: 'json',
				default: '',
				description: 'Optional query-string parameters as a JSON object',
				displayOptions: { show: { resource: ['custom'] } },
			},
			{
				displayName: 'Body (JSON)',
				name: 'customBody',
				type: 'json',
				default: '',
				description: 'Optional request body as a JSON object',
				displayOptions: { show: { resource: ['custom'], customMethod: ['POST', 'PUT', 'PATCH'] } },
			},
		],
	};

	methods = {
		credentialTest: {
			async googleWorkspaceSaApiTest(
				this: ICredentialTestFunctions,
				credential: ICredentialsDecrypted,
			): Promise<INodeCredentialTestResult> {
				const data = (credential.data ?? {}) as { saKey?: string; adminEmail?: string };
				let sa: Sa;
				try {
					sa = parseSa(data.saKey ?? '');
				} catch (e) {
					return { status: 'Error', message: `Service Account JSON Key is not valid: ${(e as Error).message}` };
				}
				if (!data.adminEmail) {
					return { status: 'Error', message: 'Admin Email is required' };
				}
				try {
					const jwt = signJwt(sa, data.adminEmail, ADMIN_SCOPE);
					const tokRes = (await this.helpers.request({
						method: 'POST',
						uri: 'https://oauth2.googleapis.com/token',
						form: { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt },
						json: true,
					})) as { access_token?: string };
					if (!tokRes.access_token) return { status: 'Error', message: 'No access token returned' };
					await this.helpers.request({
						method: 'GET',
						uri: `${ADMIN_BASE}/users?customer=my_customer&maxResults=1`,
						headers: { Authorization: `Bearer ${tokRes.access_token}` },
						json: true,
					});
					return { status: 'OK', message: 'Authentication successful' };
				} catch (e: any) {
					return {
						status: 'Error',
						message: `Authentication failed: ${`${e.message ?? e}`.slice(0, 240)}`,
					};
				}
			},
		},
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const creds = await this.getCredentials('googleWorkspaceSaApi');
		let sa: Sa;
		try {
			sa = parseSa(creds.saKey as string);
		} catch (e) {
			throw new NodeOperationError(this.getNode(), (e as Error).message);
		}
		const adminEmail = creds.adminEmail as string;
		if (!adminEmail) throw new NodeOperationError(this.getNode(), 'Credential is missing the Admin Email');

		const resource = this.getNodeParameter('resource', 0) as string;
		const operation = this.getNodeParameter('operation', 0) as string;
		const items = this.getInputData();
		const returnData: INodeExecutionData[] = [];

		for (let i = 0; i < items.length; i++) {
			try {
				if (resource === 'user' && operation === 'list') {
					const returnAll = this.getNodeParameter('returnAll', i, false) as boolean;
					const limit = this.getNodeParameter('limit', i, 50) as number;
					const tok = await mintToken(this, sa, adminEmail, ADMIN_SCOPE);
					let pageToken = '';
					const users: IDataObject[] = [];
					do {
						const page = await gReq(this, tok, 'GET', `${ADMIN_BASE}/users`, {
							customer: 'my_customer',
							maxResults: returnAll ? 500 : Math.min(limit - users.length, 500),
							orderBy: 'email',
							...(pageToken ? { pageToken } : {}),
						});
						for (const u of (page.users ?? []) as IDataObject[]) {
							users.push(u);
							if (!returnAll && users.length >= limit) break;
						}
						pageToken = page.nextPageToken ?? '';
					} while (pageToken && (returnAll || users.length < limit));
					for (const u of users) returnData.push({ json: u, pairedItem: { item: i } });
				} else if (resource === 'user' && operation === 'get') {
					const userKey = this.getNodeParameter('userKey', i) as string;
					const tok = await mintToken(this, sa, adminEmail, ADMIN_SCOPE);
					const u = await gReq(this, tok, 'GET', `${ADMIN_BASE}/users/${encodeURIComponent(userKey)}`);
					returnData.push({ json: u as IDataObject, pairedItem: { item: i } });
				} else if (resource === 'message' && operation === 'list') {
					const mailbox = this.getNodeParameter('userEmail', i) as string;
					const q = this.getNodeParameter('q', i, '') as string;
					const returnAll = this.getNodeParameter('returnAll', i, false) as boolean;
					const limit = this.getNodeParameter('limit', i, 50) as number;
					const tok = await mintToken(this, sa, mailbox, GMAIL_SCOPE);
					let pageToken = '';
					const msgs: IDataObject[] = [];
					do {
						const page = await gReq(this, tok, 'GET', `${GMAIL_BASE}/users/me/messages`, {
							maxResults: returnAll ? 500 : Math.min(limit - msgs.length, 500),
							...(q ? { q } : {}),
							...(pageToken ? { pageToken } : {}),
						});
						for (const m of (page.messages ?? []) as IDataObject[]) {
							msgs.push(m);
							if (!returnAll && msgs.length >= limit) break;
						}
						pageToken = page.nextPageToken ?? '';
					} while (pageToken && (returnAll || msgs.length < limit));
					for (const m of msgs) returnData.push({ json: { mailbox, ...m }, pairedItem: { item: i } });
				} else if (resource === 'message' && operation === 'get') {
					const mailbox = this.getNodeParameter('userEmail', i) as string;
					const messageId = this.getNodeParameter('messageId', i) as string;
					const format = this.getNodeParameter('format', i, 'full') as string;
					const tok = await mintToken(this, sa, mailbox, GMAIL_SCOPE);
					const msg = (await gReq(
						this,
						tok,
						'GET',
						`${GMAIL_BASE}/users/me/messages/${encodeURIComponent(messageId)}`,
						{ format },
					)) as IDataObject;
					returnData.push({ json: { mailbox, ...msg }, pairedItem: { item: i } });
				} else if (resource === 'message' && operation === 'history') {
					const mailbox = this.getNodeParameter('userEmail', i) as string;
					const startHistoryId = this.getNodeParameter('startHistoryId', i) as string;
					const historyTypes = this.getNodeParameter('historyTypes', i, ['messageAdded']) as string[];
					const tok = await mintToken(this, sa, mailbox, GMAIL_SCOPE);
					let pageToken = '';
					const records: IDataObject[] = [];
					do {
						const page = await gReq(this, tok, 'GET', `${GMAIL_BASE}/users/me/history`, {
							startHistoryId,
							historyTypes,
							...(pageToken ? { pageToken } : {}),
						});
						for (const h of (page.history ?? []) as IDataObject[]) records.push(h);
						pageToken = page.nextPageToken ?? '';
					} while (pageToken);
					returnData.push({ json: { mailbox, history: records }, pairedItem: { item: i } });
				} else if (resource === 'custom' && operation === 'call') {
					const customUser = this.getNodeParameter('customUser', i) as string;
					const scope = this.getNodeParameter('customScope', i) as string;
					const method = this.getNodeParameter('customMethod', i, 'GET') as IHttpRequestMethods;
					const url = this.getNodeParameter('customUrl', i) as string;
					const rawQs = this.getNodeParameter('customQuery', i, '') as string | IDataObject;
					const rawBody = this.getNodeParameter('customBody', i, '') as string | IDataObject;
					const parseJson = (v: string | IDataObject, field: string): IDataObject | undefined => {
						if (v === '' || v === undefined || v === null) return undefined;
						if (typeof v === 'object') return v;
						try {
							return JSON.parse(v) as IDataObject;
						} catch {
							throw new NodeOperationError(this.getNode(), `${field} is not valid JSON`, { itemIndex: i });
						}
					};
					const qs = parseJson(rawQs, 'Query Parameters (JSON)');
					const body = ['POST', 'PUT', 'PATCH'].includes(method) ? parseJson(rawBody, 'Body (JSON)') : undefined;
					const tok = await mintToken(this, sa, customUser, scope);
					const res = (await gReq(this, tok, method, url, qs, body)) as IDataObject;
					returnData.push({ json: res ?? { success: true }, pairedItem: { item: i } });
				} else {
					throw new NodeOperationError(this.getNode(), `Unsupported operation: ${resource}/${operation}`, {
						itemIndex: i,
					});
				}
			} catch (e: any) {
				if (this.continueOnFail()) {
					returnData.push({ json: { error: `${e.message ?? e}`.slice(0, 300) }, pairedItem: { item: i } });
					continue;
				}
				if (e instanceof NodeOperationError) throw e;
				throw new NodeOperationError(this.getNode(), `${e.message ?? e}`, { itemIndex: i });
			}
		}

		return [returnData];
	}
}
