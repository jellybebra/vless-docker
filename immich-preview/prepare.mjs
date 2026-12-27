import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import helmet from 'helmet';
import { controllers as futoBackupsControllers } from '@futo-org/backups-orchestrator-api';
import { excludePaths, serverVersion } from './dist/constants.js';
import { controllers } from './dist/controllers/index.js';
import { defaults, mapPublicConfig } from './dist/dtos/config.dto.js';
import { ServerVersionResponseDto } from './dist/dtos/server.dto.js';
import { applyCspHashes } from './dist/utils/helmet.js';
import { mimeTypes } from './dist/utils/mime-types.js';
import {
  isDuplicateDetectionEnabled,
  isFacialRecognitionEnabled,
  isOcrEnabled,
  isSmartSearchEnabled,
} from './dist/utils/misc.js';

const outDir = process.argv[2] || '/build/immich-data';
const webRoot = '/build/www';
const helmetPath = '/usr/src/app/server/helmet.json';

const METHOD_MAP = {
  0: 'GET',
  1: 'POST',
  2: 'PUT',
  3: 'DELETE',
  4: 'PATCH',
  5: 'ALL',
  6: 'OPTIONS',
  7: 'HEAD',
};

function deterministicUuidV4(seed) {
  const bytes = createHash('sha256').update(seed).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function normalizePath(p) {
  const collapsed = ('/' + p).replace(/\/+/g, '/');
  return collapsed.length > 1 ? collapsed.replace(/\/+$/, '') : collapsed;
}

function buildHelmetHeaders() {
  const helmetCfg = JSON.parse(readFileSync(helmetPath, 'utf8'));
  const cspManifest = JSON.parse(readFileSync(join(webRoot, '.csp.json'), 'utf8'));
  helmetCfg.contentSecurityPolicy.directives = applyCspHashes(
    helmetCfg.contentSecurityPolicy.directives,
    cspManifest,
  );
  const mw = helmet(helmetCfg);
  const headers = {};
  mw(
    {},
    {
      setHeader(k, v) {
        headers[k] = String(v);
      },
      removeHeader() {},
    },
    () => {},
  );
  return headers;
}

function extractRoutes() {
  const excludedSet = new Set(excludePaths.map(normalizePath));
  const authRoutes = [];
  const publicRoutes = [];
  const seen = new Set();

  const addController = (ctrl, forcePrivate) => {
    const prefix = Reflect.getMetadata('path', ctrl) || '';
    const proto = ctrl.prototype;
    for (const name of Object.getOwnPropertyNames(proto)) {
      if (name === 'constructor') continue;
      const fn = proto[name];
      if (typeof fn !== 'function') continue;
      const methodNum = Reflect.getMetadata('method', fn);
      const routePath = Reflect.getMetadata('path', fn);
      if (methodNum === undefined) continue;
      const method = METHOD_MAP[methodNum];
      if (!method) continue;

      const rawPath = normalizePath(`${prefix}/${routePath === '/' ? '' : routePath || ''}`);
      const isExcluded = excludedSet.has(rawPath);
      const fullPath = isExcluded ? rawPath : normalizePath(`/api${rawPath === '/' ? '' : rawPath}`);
      const auth = forcePrivate
        ? { public: false }
        : Reflect.getMetadata('auth_route', fn) || Reflect.getMetadata('auth_route', ctrl) || {};

      const key = `${method} ${fullPath}`;
      if (seen.has(key)) continue;
      seen.add(key);

      if (auth.public) {
        publicRoutes.push(key);
      } else {
        authRoutes.push({ method, path: fullPath });
      }
    }
  };

  for (const ctrl of controllers) {
    addController(ctrl, false);
  }
  for (const ctrl of futoBackupsControllers) {
    addController(ctrl, true);
  }

  authRoutes.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
  publicRoutes.sort();
  return { authRoutes, publicRoutes };
}

function formatUploadLimits(upload) {
  const limits = {
    'max-size': upload.maxSize,
    'min-size': upload.minSize,
    'max-append-size': upload.maxAppendSize,
    'min-append-size': upload.minAppendSize,
    'max-age': upload.maxAge,
  };
  return Object.entries(limits)
    .filter(([, value]) => value !== null && value !== undefined)
    .map(([key, value]) => `${key}=${value}`)
    .join(', ');
}

const headers = buildHelmetHeaders();
const { authRoutes, publicRoutes } = extractRoutes();

const expectedPublic = [
  'GET /.well-known/immich',
  'GET /.well-known/webauthn',
  'GET /api/admin/maintenance/status',
  'GET /api/oauth/mobile-redirect',
  'GET /api/public/config',
  'GET /api/public/config/defaults',
  'GET /api/server/config',
  'GET /api/server/features',
  'GET /api/server/media-types',
  'GET /api/server/ping',
  'GET /api/server/version',
  'GET /api/server/version-history',
  'GET /custom.css',
  'OPTIONS /api/uploads',
  'POST /api/admin/database-backups/start-restore',
  'POST /api/admin/maintenance/login',
  'POST /api/auth/admin-sign-up',
  'POST /api/auth/exchange',
  'POST /api/auth/login',
  'POST /api/oauth/authorize',
  'POST /api/oauth/backchannel-logout',
  'POST /api/oauth/callback',
  'POST /api/passkeys/authentication/finish',
  'POST /api/passkeys/authentication/start',
];

const missingPublic = expectedPublic.filter((r) => !publicRoutes.includes(r));
const extraPublic = publicRoutes.filter((r) => !expectedPublic.includes(r));
if (missingPublic.length || extraPublic.length) {
  throw new Error(
    `Public Immich routes changed; review mock before upgrading.\nMissing: ${missingPublic.join(', ')}\nExtra: ${extraPublic.join(', ')}`,
  );
}

const publicConfig = mapPublicConfig(defaults);
const versionStr = serverVersion.toString();
const indexStat = statSync(join(webRoot, 'index.html'));
// 1d 2h 17m 43.318s after the release build timestamp so the install date looks natural.
const installedAt = new Date(indexStat.mtimeMs + 94_663_318).toISOString();

const serverConfig = {
  loginPageMessage: defaults.server.loginPageMessage,
  trashDays: defaults.trash.days,
  userDeleteDelay: defaults.user.deleteDelay,
  oauthButtonText: defaults.oauth.buttonText,
  oauthAccountManagementUrl: defaults.oauth.accountManagementUrl,
  isInitialized: true,
  isOnboarded: true,
  externalDomain: defaults.server.externalDomain,
  publicUsers: defaults.server.publicUsers,
  mapDarkStyleUrl: defaults.map.darkStyle,
  mapLightStyleUrl: defaults.map.lightStyle,
  maintenanceMode: false,
  minFaces: defaults.machineLearning.facialRecognition.minFaces,
};

const serverFeatures = {
  smartSearch: isSmartSearchEnabled(defaults.machineLearning),
  facialRecognition: isFacialRecognitionEnabled(defaults.machineLearning),
  duplicateDetection: isDuplicateDetectionEnabled(defaults.machineLearning),
  map: defaults.map.enabled,
  reverseGeocoding: defaults.reverseGeocoding.enabled,
  importFaces: defaults.metadata.faces.import,
  sidecar: true,
  search: true,
  trash: defaults.trash.enabled,
  oauth: defaults.oauth.enabled,
  oauthAutoLaunch: defaults.oauth.autoLaunch,
  ocr: isOcrEnabled(defaults.machineLearning),
  passwordLogin: defaults.passwordLogin.enabled,
  configFile: false,
  email: defaults.notifications.smtp.enabled,
  realtimeTranscoding: defaults.ffmpeg.realtime.enabled,
};

const manifest = {
  headers,
  uploadLimits: formatUploadLimits(defaults.upload),
  payloads: {
    wellKnownImmich: { api: { endpoint: '/api' } },
    serverPing: { res: 'pong' },
    serverVersion: ServerVersionResponseDto.fromSemVer(serverVersion),
    serverVersionHistory: [
      {
        id: deterministicUuidV4(`immich-version-history:${versionStr}`),
        createdAt: installedAt,
        version: versionStr,
      },
    ],
    serverConfig,
    serverFeatures,
    serverMediaTypes: {
      video: Object.keys(mimeTypes.video),
      image: Object.keys(mimeTypes.image),
      sidecar: Object.keys(mimeTypes.sidecar),
    },
    publicConfig,
    publicConfigDefaults: publicConfig,
    maintenanceStatus: { active: false, action: 'end' },
  },
  authRoutes,
};

mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'manifest.json'), JSON.stringify(manifest));

// Remove build-only CSP manifest so it is never shipped in the runtime image.
rmSync(join(webRoot, '.csp.json'), { force: true });
