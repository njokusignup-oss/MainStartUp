/*
 * CredentialGuard — high-value brand catalogue.
 *
 * keywords: [token, mode]
 *   'sub'    — appears anywhere inside a hostname label (distinctive brands)
 *   'prefix' — a hostname token starts with it ("chase-login" yes, "purchase" no)
 *   'exact'  — a hostname token equals it (short/ambiguous words: "aws", "dhl")
 * domains:  official registrable domains (or subdomains of them).
 * domainPatterns: regexes tested against the registrable domain (ccTLD families).
 * text: words that identify the brand in page titles.
 *
 * Domains that host *user-controlled* content (googleusercontent.com,
 * amazonaws.com, dropboxusercontent.com, force.com …) are intentionally NOT
 * listed as official.
 */
(function (root) {
  'use strict';

  const BRANDS = [
    {
      key: 'microsoft', label: 'Microsoft 365',
      keywords: [['microsoft', 'sub'], ['office365', 'sub'], ['microsoftonline', 'sub'], ['msonline', 'sub'],
        ['onedrive', 'sub'], ['sharepoint', 'sub'], ['outlook', 'prefix'], ['hotmail', 'sub'], ['azuread', 'sub'],
        ['entraid', 'sub'], ['o365', 'exact'], ['m365', 'exact']],
      domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'office365.com', 'outlook.com',
        'sharepoint.com', 'onedrive.com', 'hotmail.com', 'msn.com', 'azure.com', 'microsoft365.com',
        'cloud.microsoft', 'skype.com', 'bing.com', 'xbox.com', 'msauth.net', 'msftauth.net', 'aka.ms',
        'live.net', 'office.net', 'windows.com', 'microsoftonline-p.com', 'msidentity.com'],
      text: ['microsoft', 'office 365', 'office365', 'outlook', 'onedrive', 'sharepoint', 'microsoft 365', 'entra']
    },
    {
      key: 'google', label: 'Google',
      keywords: [['google', 'sub'], ['gmail', 'sub'], ['googledrive', 'sub'], ['gdrive', 'exact'], ['googledocs', 'sub']],
      domains: ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'gstatic.com', 'withgoogle.com',
        'google.dev', 'android.com', 'chrome.com', 'googleapis.com'],
      domainPatterns: [/^google\.(com?\.)?[a-z]{2,3}$/],
      text: ['google', 'gmail', 'google workspace', 'google drive']
    },
    {
      key: 'okta', label: 'Okta',
      keywords: [['okta', 'sub']],
      domains: ['okta.com', 'oktapreview.com', 'okta-emea.com', 'okta-gov.com', 'oktacdn.com', 'okta.mil'],
      text: ['okta']
    },
    {
      key: 'chase', label: 'Chase',
      keywords: [['chase', 'prefix'], ['jpmorgan', 'sub']],
      domains: ['chase.com', 'jpmorganchase.com', 'jpmorgan.com', 'chasecdn.com'],
      text: ['chase bank', 'chase online', 'jpmorgan']
    },
    {
      key: 'paypal', label: 'PayPal',
      keywords: [['paypal', 'sub']],
      domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'],
      text: ['paypal']
    },
    {
      key: 'apple', label: 'Apple ID',
      keywords: [['apple', 'prefix'], ['icloud', 'sub'], ['appleid', 'sub']],
      domains: ['apple.com', 'icloud.com', 'me.com', 'mzstatic.com'],
      text: ['apple id', 'icloud']
    },
    {
      key: 'amazon', label: 'Amazon / AWS',
      keywords: [['amazon', 'sub'], ['aws', 'exact'], ['awsconsole', 'sub']],
      domains: ['amazon.com', 'signin.aws', 'aws.com', 'amazon.dev'],
      domainPatterns: [/^amazon\.(com?\.)?[a-z]{2,3}$/],
      text: ['amazon', 'aws management console', 'amazon web services']
    },
    {
      key: 'meta', label: 'Facebook / Instagram',
      keywords: [['facebook', 'sub'], ['instagram', 'sub'], ['whatsapp', 'sub'], ['metabusiness', 'sub']],
      domains: ['facebook.com', 'fb.com', 'messenger.com', 'instagram.com', 'whatsapp.com', 'meta.com', 'facebookmail.com'],
      text: ['facebook', 'instagram', 'whatsapp', 'meta business']
    },
    { key: 'linkedin', label: 'LinkedIn', keywords: [['linkedin', 'sub']], domains: ['linkedin.com', 'lnkd.in'], text: ['linkedin'] },
    { key: 'netflix', label: 'Netflix', keywords: [['netflix', 'sub']], domains: ['netflix.com'], text: ['netflix'] },
    { key: 'wellsfargo', label: 'Wells Fargo', keywords: [['wellsfargo', 'sub']], domains: ['wellsfargo.com', 'wf.com'], text: ['wells fargo'] },
    { key: 'bofa', label: 'Bank of America', keywords: [['bankofamerica', 'sub'], ['bofa', 'exact']], domains: ['bankofamerica.com', 'bofa.com'], text: ['bank of america'] },
    { key: 'citi', label: 'Citi', keywords: [['citibank', 'sub']], domains: ['citi.com', 'citibank.com'], text: ['citibank'] },
    { key: 'dropbox', label: 'Dropbox', keywords: [['dropbox', 'sub']], domains: ['dropbox.com'], text: ['dropbox'] },
    { key: 'docusign', label: 'DocuSign', keywords: [['docusign', 'sub']], domains: ['docusign.com', 'docusign.net'], text: ['docusign'] },
    { key: 'adobe', label: 'Adobe', keywords: [['adobe', 'prefix']], domains: ['adobe.com', 'adobelogin.com', 'adobe.io'], text: ['adobe document cloud', 'adobe sign'] },
    { key: 'salesforce', label: 'Salesforce', keywords: [['salesforce', 'sub']], domains: ['salesforce.com'], text: ['salesforce'] },
    { key: 'slack', label: 'Slack', keywords: [['slack', 'exact']], domains: ['slack.com'], text: [] },
    { key: 'github', label: 'GitHub', keywords: [['github', 'sub']], domains: ['github.com'], text: ['github'] },
    { key: 'coinbase', label: 'Coinbase', keywords: [['coinbase', 'sub']], domains: ['coinbase.com'], text: ['coinbase'] },
    { key: 'binance', label: 'Binance', keywords: [['binance', 'sub']], domains: ['binance.com'], text: ['binance'] },
    { key: 'metamask', label: 'MetaMask', keywords: [['metamask', 'sub']], domains: ['metamask.io'], text: ['metamask'] },
    { key: 'duo', label: 'Duo Security', keywords: [['duosecurity', 'sub']], domains: ['duosecurity.com', 'duo.com'], text: ['duo security'] },
    { key: 'ping', label: 'Ping Identity', keywords: [['pingidentity', 'sub'], ['pingone', 'sub']], domains: ['pingidentity.com', 'pingone.com', 'pingone.eu'], text: ['pingone'] },
    { key: 'yahoo', label: 'Yahoo', keywords: [['yahoo', 'sub']], domains: ['yahoo.com'], domainPatterns: [/^yahoo\.(com?\.)?[a-z]{2,3}$/], text: ['yahoo mail'] },
    { key: 'dhl', label: 'DHL', keywords: [['dhl', 'exact']], domains: ['dhl.com', 'dhl.de'], text: [] },
    { key: 'usps', label: 'USPS', keywords: [['usps', 'exact']], domains: ['usps.com'], text: [] },
    { key: 'fedex', label: 'FedEx', keywords: [['fedex', 'sub']], domains: ['fedex.com'], text: [] },
    { key: 'steam', label: 'Steam', keywords: [['steamcommunity', 'sub'], ['steampowered', 'sub']], domains: ['steamcommunity.com', 'steampowered.com'], text: [] },
    { key: 'zoom', label: 'Zoom', keywords: [['zoom', 'exact']], domains: ['zoom.us', 'zoom.com', 'zoomgov.com'], text: [] }
  ];

  // Generic credential-lure words. Only checked against the *registrable* label
  // (e.g. "secure-login-portal" in secure-login-portal.com) because subdomains
  // such as login.example.com are ubiquitous on legitimate sites.
  const LURE_KEYWORDS = ['login', 'signin', 'logon', 'verify', 'verification', 'secure', 'security', 'account',
    'accounts', 'update', 'auth', 'authenticate', 'sso', 'wallet', 'banking', 'password', 'recover', 'recovery',
    'unlock', 'suspended', 'confirm', 'validate', 'webmail', 'billing', 'invoice', 'support-ticket', 'helpdesk'];

  const SUSPICIOUS_TLDS = new Set(['zip', 'mov', 'top', 'xyz', 'icu', 'click', 'cyou', 'cfd', 'sbs', 'rest',
    'quest', 'buzz', 'monster', 'gq', 'ml', 'cf', 'tk', 'ga', 'work', 'support', 'country', 'kim', 'lol', 'bond']);

  const api = { BRANDS, LURE_KEYWORDS, SUSPICIOUS_TLDS };
  root.CGBrands = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
