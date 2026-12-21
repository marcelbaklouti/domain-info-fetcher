import {
  asArray,
  asNonEmptyString,
  isJsonObject,
  parseJson,
  type AgentScanContext,
  type CheckOutcome,
} from './context.js';
import { loadAgentCard } from './checks-discovery.js';
import { readJsonLdTypes, readMetaContent } from './markup.js';

const DATE_VERSION_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const PAYMENT_REQUIRED_STATUS = 402;
const X402_PROBE_PATHS = ['/', '/api', '/api/v1'];
const HTTP_METHODS = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace']);
const COMMERCE_JSON_LD_TYPES = new Set([
  'Product',
  'Offer',
  'AggregateOffer',
  'Store',
  'OnlineStore',
]);
const COMMERCE_PLATFORM_MARKERS: readonly { name: string; pattern: RegExp }[] = [
  { name: 'Shopify', pattern: /cdn\.shopify\.com|Shopify\.theme/i },
  { name: 'WooCommerce', pattern: /woocommerce/i },
  { name: 'Magento', pattern: /Magento_|mage\/cookies/i },
  { name: 'BigCommerce', pattern: /bigcommerce\.com/i },
  { name: 'PrestaShop', pattern: /prestashop/i },
  { name: 'Shopware', pattern: /shopware/i },
];

function hasPaymentRequirements(value: unknown): boolean {
  return (
    isJsonObject(value) &&
    asArray(value.accepts).some(
      (requirement) =>
        isJsonObject(requirement) &&
        asNonEmptyString(requirement.scheme) !== null &&
        asNonEmptyString(requirement.network) !== null
    )
  );
}

export async function checkX402(context: AgentScanContext): Promise<CheckOutcome> {
  for (const path of X402_PROBE_PATHS) {
    const resource = await context.fetch(path, 'application/json, */*');
    if (resource.status !== PAYMENT_REQUIRED_STATUS) {
      continue;
    }
    const header = resource.headers['payment-required'];
    const headerPayload =
      header === undefined ? undefined : parseJson(Buffer.from(header, 'base64').toString('utf8'));
    if (hasPaymentRequirements(headerPayload)) {
      return {
        status: 'pass',
        message: `${path} answers HTTP 402 with x402 payment requirements (PAYMENT-REQUIRED header)`,
        evidence: resource.url,
      };
    }
    if (hasPaymentRequirements(parseJson(resource.body))) {
      return {
        status: 'pass',
        message: `${path} answers HTTP 402 with x402 payment requirements (JSON body)`,
        evidence: resource.url,
      };
    }
  }
  return { status: 'fail', message: 'No route answers HTTP 402 with x402 payment requirements' };
}

function isValidPaymentOffer(offer: unknown): boolean {
  if (!isJsonObject(offer)) {
    return false;
  }
  const hasValidAmount =
    offer.amount === null ||
    (typeof offer.amount === 'string' && /^(?:0|[1-9]\d*)$/.test(offer.amount));
  return (
    (offer.intent === 'charge' || offer.intent === 'session') &&
    asNonEmptyString(offer.method) !== null &&
    hasValidAmount
  );
}

export async function checkMpp(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, value } = await context.fetchJson('/openapi.json', 'application/json');
  if (!resource.successful || !isJsonObject(value) || !isJsonObject(value.paths)) {
    return {
      status: 'fail',
      message: 'No OpenAPI document at /openapi.json',
      evidence: resource.url,
    };
  }
  let payableOperations = 0;
  for (const pathItem of Object.values(value.paths)) {
    if (!isJsonObject(pathItem)) {
      continue;
    }
    for (const [method, operation] of Object.entries(pathItem)) {
      if (!HTTP_METHODS.has(method) || !isJsonObject(operation)) {
        continue;
      }
      const paymentInfo = operation['x-payment-info'];
      const offers = isJsonObject(paymentInfo)
        ? Array.isArray(paymentInfo.offers)
          ? paymentInfo.offers
          : [paymentInfo]
        : [];
      if (offers.some(isValidPaymentOffer)) {
        payableOperations += 1;
      }
    }
  }
  if (payableOperations === 0) {
    return {
      status: 'fail',
      message: '/openapi.json has no operation with a valid x-payment-info offer',
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: `${payableOperations} operation(s) in /openapi.json declare MPP payment offers`,
    evidence: resource.url,
  };
}

export async function checkUcp(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, value } = await context.fetchJson('/.well-known/ucp', 'application/json');
  const profile = isJsonObject(value) && isJsonObject(value.ucp) ? value.ucp : null;
  const version = profile === null ? null : asNonEmptyString(profile.version);
  if (!resource.successful || version === null || !DATE_VERSION_PATTERN.test(version)) {
    return {
      status: 'fail',
      message: resource.successful
        ? 'The UCP profile has no ucp.version in YYYY-MM-DD format'
        : 'No UCP profile at /.well-known/ucp',
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: `UCP profile found (version ${version})`,
    evidence: resource.url,
  };
}

function isAbsoluteHttpUrl(value: unknown): boolean {
  try {
    return typeof value === 'string' && /^https?:$/.test(new URL(value).protocol);
  } catch {
    return false;
  }
}

export async function checkAcp(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, value } = await context.fetchJson('/.well-known/acp.json', 'application/json');
  if (!resource.successful || !isJsonObject(value)) {
    return {
      status: 'fail',
      message: 'No ACP discovery document at /.well-known/acp.json',
      evidence: resource.url,
    };
  }
  const protocol = isJsonObject(value.protocol) ? value.protocol : {};
  const supportedVersions = asArray(protocol.supported_versions);
  const capabilities = isJsonObject(value.capabilities) ? value.capabilities : {};
  const problems = [
    asNonEmptyString(protocol.name) === null ? 'protocol.name' : null,
    DATE_VERSION_PATTERN.test(asNonEmptyString(protocol.version) ?? '') ? null : 'protocol.version',
    supportedVersions.length > 0 &&
    supportedVersions.every(
      (version) => typeof version === 'string' && DATE_VERSION_PATTERN.test(version)
    )
      ? null
      : 'protocol.supported_versions',
    isAbsoluteHttpUrl(value.api_base_url) ? null : 'api_base_url',
    asArray(value.transports).length > 0 ? null : 'transports',
    asArray(capabilities.services).length > 0 ? null : 'capabilities.services',
  ].filter((problem) => problem !== null);
  if (problems.length > 0) {
    return {
      status: 'fail',
      message: `The ACP discovery document is missing or has invalid ${problems.join(', ')}`,
      evidence: resource.url,
    };
  }
  return { status: 'pass', message: 'ACP discovery document found', evidence: resource.url };
}

export async function checkAp2(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, card } = await loadAgentCard(context);
  if (card === null) {
    return { status: 'fail', message: 'No A2A Agent Card, which AP2 requires' };
  }
  const capabilities = isJsonObject(card.capabilities) ? card.capabilities : {};
  const declaresAp2 = asArray(capabilities.extensions).some(
    (extension) => isJsonObject(extension) && /ap2/i.test(asNonEmptyString(extension.uri) ?? '')
  );
  return declaresAp2
    ? {
        status: 'pass',
        message: 'The A2A Agent Card declares the AP2 extension',
        evidence: resource.url,
      }
    : {
        status: 'fail',
        message: 'The A2A Agent Card declares no AP2 extension',
        evidence: resource.url,
      };
}

export function detectCommerceSignals(context: AgentScanContext): string[] {
  const html = context.homepage.body;
  const signals: string[] = [];
  const structuredTypes = readJsonLdTypes(html).filter((type) => COMMERCE_JSON_LD_TYPES.has(type));
  if (structuredTypes.length > 0) {
    signals.push(`schema.org ${structuredTypes.join(', ')} markup`);
  }
  const openGraphType = readMetaContent(html, 'og:type');
  if (openGraphType !== null && /^product/i.test(openGraphType)) {
    signals.push(`og:type ${openGraphType}`);
  }
  for (const { name, pattern } of COMMERCE_PLATFORM_MARKERS) {
    if (pattern.test(html)) {
      signals.push(`${name} platform`);
    }
  }
  if (/href\s*=\s*["'][^"']*\/(?:cart|checkout|basket|warenkorb)\b/i.test(html)) {
    signals.push('cart or checkout link');
  }
  return signals;
}
