<?php

/*
 * Namingo EPP Registrar module for WHMCS
 *
 * Copyright (c) 2023-2027 Association NAMINGO
 * Copyright (c) 2025-2027 Namingo contributors
 *
 * Originally developed by Taras Kondratyuk,
 * with contributions from Terbora Ltd.
 *
 * Based on Generic EPP with DNSsec Registrar Module for WHMCS written in 2019 by Lilian Rudenco (info@xpanel.com)
 * Work of Lilian Rudenco is under http://opensource.org/licenses/afl-3.0.php Academic Free License (AFL 3.0)
 * https://github.com/xpanel/Generic-EPP-with-DNSsec-Registrar-Module-for-WHMCS
 *
 * Licensed under the MIT License.
 * See the LICENSE file distributed with this software for the full license text.
 *
 * SPDX-License-Identifier: MIT
 */

if (!defined("WHMCS")) {
    die("This file cannot be accessed directly");
}

require_once __DIR__ . '/lib/epp/autoload.php';

use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use WHMCS\Carbon;
use WHMCS\Domain\Registrar\Domain;
use WHMCS\Domains\DomainLookup\ResultsList;
use WHMCS\Domains\DomainLookup\SearchResult;
use Pinga\Tembo\EppRegistryFactory;

function epp_MetaData()
{
    return array(
        'DisplayName' => 'EPP Registrar',
        'APIVersion' => '1.1',
    );
}

function epp_isMinDataSet(array $params): bool
{
    return !empty($params['gtld'])
        && !empty($params['min_data_set']);
}

function epp_isHostAttr(array $params): bool
{
    return ($params['ns_mode'] ?? 'hostObj') === 'hostAttr';
}

function epp_getConfigArray(array $params = [])
{
    if (empty($params['gtld'])) {
        epp_create_table();
        epp_create_column();
    }

    return [
        'FriendlyName' => [
            'Type'  => 'System',
            'Value' => 'EPP Registrar',
        ],

        'Description' => [
            'Type'  => 'System',
            'Value' => 'Connect WHMCS to any domain registry using the standard EPP protocol.',
        ],

        'host' => [
            'FriendlyName' => 'EPP Hostname',
            'Type'         => 'text',
            'Size'         => '32',
            'Description'  => 'Registry EPP endpoint hostname (e.g. epp.registry.tld).',
        ],

        'port' => [
            'FriendlyName' => 'EPP Port',
            'Type'         => 'text',
            'Size'         => '5',
            'Default'      => '700',
            'Description'  => 'TCP port used by the registry (700 is the standard EPP port, but some registries use a different value).',
        ],

        'tls_version' => [
            'FriendlyName' => 'Prefer TLS 1.3',
            'Type'         => 'yesno',
            'Description'  => 'Use TLS 1.3 when available; falls back to older TLS if the registry does not support it.',
        ],

        'verify_peer' => [
            'FriendlyName' => 'Verify TLS Certificate',
            'Type'         => 'yesno',
            'Description'  => 'Validate the registry server certificate (recommended). Disable only for test environments.',
        ],

        'cafile' => [
            'FriendlyName' => 'CA Bundle Path',
            'Type'         => 'text',
            'Default'      => '',
            'Description'  => 'Path to a CA bundle file used to verify the registry certificate (required when “Verify TLS Certificate” is enabled).',
        ],

        'local_cert' => [
            'FriendlyName' => 'Client Certificate (PEM)',
            'Type'         => 'text',
            'Default'      => 'cert.pem',
            'Description'  => 'Path to your registrar client certificate in PEM format.',
        ],

        'local_pk' => [
            'FriendlyName' => 'Client Private Key',
            'Type'         => 'text',
            'Default'      => 'key.pem',
            'Description'  => 'Path to your private key file (PEM).',
        ],

        'passphrase' => [
            'FriendlyName' => 'Private Key Passphrase',
            'Type'         => 'password',
            'Size'         => '32',
            'Description'  => 'Passphrase for the private key (leave blank if the key is not encrypted).',
        ],

        'clid' => [
            'FriendlyName' => 'Client ID (clID)',
            'Type'         => 'text',
            'Size'         => '20',
            'Description'  => 'Registrar identifier provided by the registry.',
        ],

        'pw' => [
            'FriendlyName' => 'Client Password',
            'Type'         => 'password',
            'Size'         => '32',
            'Description'  => 'EPP login password provided by the registry.',
        ],

        'registrarprefix' => [
            'FriendlyName' => 'Object ID Prefix',
            'Type'         => 'text',
            'Size'         => '16',
            'Description'  => 'Prefix used when generating registry object IDs (contacts/hosts). Use the value required by the registry, if any.',
        ],

        'contact_postal_type' => [
            'FriendlyName' => 'Contact Postal Address Type',
            'Type'         => 'dropdown',
            'Options'      => 'int,loc',
            'Default'      => 'int',
            'Description'  => 'EPP postalInfo type used when creating contacts. int = internationalized format; loc = localized format.',
        ],

        'registry_profile' => [
            'FriendlyName' => 'Registry Profile',
            'Type'    => 'dropdown',
            'Options'      => 'generic,GE,EU,FR,HR,LV,MX,PL,PT,RO,SE,SI,SWITCH,UA,VRSN',
            'Default'     => 'generic',
            'Description' => 'Select the registry profile matching the registry implementation. <a href="https://github.com/getnamingo/whmcs-epp-registrar" target="_blank">List of profiles</a>',
        ],

        'ns_mode' => [
            'FriendlyName' => 'Nameserver Mode',
            'Type'         => 'dropdown',
            'Options'      => 'hostObj,hostAttr',
            'Default'      => 'hostObj',
            'Description'  => 'hostObj uses EPP host objects (default). hostAttr embeds nameservers directly in domain commands; host create/modify/delete operations are unavailable.',
        ],

        'set_authinfo_on_info' => [
            'FriendlyName' => 'Set AuthInfo on Request',
            'Type'         => 'yesno',
            'Default'      => '',
            'Description'  => 'Enable if the registry does not return the transfer code on domain info and requires setting it manually first.',
        ],

        'login_objects' => [
            'FriendlyName' => 'EPP Login Objects',
            'Type'        => 'textarea',
            'Default'     => '',
            'Rows'        => 5,
            'Description' =>
                'Comma-separated EPP login object URIs.<br>' .
                'Leave empty to use defaults.<br>' .
                '<code>urn:ietf:params:xml:ns:domain-1.0, urn:ietf:params:xml:ns:contact-1.0, urn:ietf:params:xml:ns:host-1.0</code>',
        ],

        'login_extensions' => [
            'FriendlyName' => 'EPP Login Extensions',
            'Type'        => 'textarea',
            'Default'     => '',
            'Rows'        => 5,
            'Description' =>
                'Comma-separated EPP login extension URIs.<br>' .
                'Leave empty to use defaults.<br>' .
                '<code>urn:ietf:params:xml:ns:secDNS-1.1, urn:ietf:params:xml:ns:rgp-1.0</code>',
        ],

        'gtld' => [
            'FriendlyName' => 'gTLD Registry',
            'Type'         => 'yesno',
            'Default'      => '',
            'Description'  => 'Enable this if the registry is a generic TLD (gTLD) operated under ICANN policies.',
        ],

        'min_data_set' => [
            'FriendlyName' => 'Use Minimum Data Set',
            'Type'         => 'yesno',
            'Default'      => '',
            'Description'  => 'Use the ICANN Minimum Data Set. Applies only when gTLD Registry is enabled.',
        ],

        'eurid_billing_contact' => [
            'FriendlyName' => 'EURid Billing Contact ID',
            'Type'         => 'text',
            'Default'      => '',
            'Description'  => 'Optional billing contact handle for EURid. Used only when EPP profile is EU.',
        ],

        'pl_contact_prefix' => [
            'FriendlyName' => 'NASK (.pl) Contact Prefix',
            'Type'         => 'text',
            'Default'      => '',
            'Description'  => 'Optional contact ID prefix for NASK (.pl). Used when EPP profile is PL.',
        ],

        'tmch_claims_period_active' => [
            'FriendlyName' => 'TMCH Claims Period Active',
            'Type'         => 'yesno',
            'Default'      => '',
            'Description'  => 'Indicates that this TLD is currently in the TMCH Claims Period. When enabled, TMCH Claims Notice checks will be performed.',
        ],

        'enable_fee_extension' => [
            'FriendlyName' => 'Enable EPP Fee Extension (Premium Domains)',
            'Type'         => 'yesno',
            'Description'  => 'Use domainCheckFee to detect and price premium domains',
            'Default'      => '',
        ],

        'debug_log' => [
            'FriendlyName' => 'EPP Debug Logging',
            'Type'         => 'yesno',
            'Default'      => '',
            'Description'  =>
                'Write EPP requests and responses to the WHMCS Module Log for troubleshooting. ' .
                'Enable only while troubleshooting, then disable.',
        ],

        'debug_log_path' => [
            'FriendlyName' => 'EPP Debug Log Path',
            'Type'         => 'text',
            'Size'         => '60',
            'Default'      => __DIR__ . '/../log',
            'Description'  => 'Absolute directory for raw EPP request and response logs.',
        ],

    ];
}

function epp_RegisterDomain(array $params = [])
{
    if (($params['registry_profile'] ?? 'generic') === 'PT' && epp_isMinDataSet($params)) {
        return ['error' => 'PT registrations require the full contact data set.'];
    }
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $currencyCode = 'USD';
        try {
            $currency = Capsule::table('tblcurrencies')->where('default', 1)->first();
            if ($currency && !empty($currency->code)) {
                $currencyCode = $currency->code;
            }
        } catch (\Throwable $e) {
            // fallback to USD
        }

        $premiumEnabled      = !empty($params['premiumEnabled']);
        $gtldEnabled         = !empty($params['gtld']);
        $feeExtensionEnabled = !empty($params['enable_fee_extension']);

        $domainCheck = $epp->domainCheck([
            'domains' => [$domain],
        ]);

        if (!empty($domainCheck['error'])) {
            throw new \Exception((string)$domainCheck['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'RegisterDomain', ['domain' => $domain, 'step' => 'domainCheck'], $domainCheck);
        }

        $domains = $domainCheck['domains'] ?? null;
        $item = null;

        if (is_array($domains)) {
            if (isset($domains[$domain]) && is_array($domains[$domain])) {
                $item = $domains[$domain];
            } else {
                $first = reset($domains);
                if (is_array($first)) {
                    $item = $first;
                }
            }
        }

        if (!$item || empty($item['name'])) {
            throw new \Exception('Domain check failed: empty response');
        }

        $avail = filter_var($item['avail'] ?? false, FILTER_VALIDATE_BOOL);

        $reason = (string)($item['reason'] ?? '');
        if ($reason === '') {
            $reason = 'Domain is not available';
        }

        if (!$avail) {
            throw new \Exception($domain . ' ' . $reason);
        }

        if (!epp_isMinDataSet($params)) {
            $contacts = [];
            $registrarPrefix = strtoupper(trim((string)($params['registrarprefix'] ?? '')));
            $contactPostalType = ($params['contact_postal_type'] ?? 'int') === 'loc' ? 'loc' : 'int';

            $contactTypeMap = [
                'EU'      => ['registrant', 'tech'],                 // EURid
                'SWITCH'=> ['registrant', 'tech'],
                'PL'=> ['registrant'],
                'GE'=> ['registrant'],
                'RO'=> ['registrant'],
                'VRSN'   => ['registrant', 'admin', 'tech', 'billing'],
                'generic'=> ['registrant', 'admin', 'tech', 'billing'],
            ];

            $profile = $params['registry_profile'] ?? 'generic';

            $contactTypes = $contactTypeMap[$profile]
                ?? $contactTypeMap['generic'];

            foreach ($contactTypes as $i => $contactType) {

                $id = strtoupper(epp_random_contact_id()) . ($registrarPrefix !== '' ? '-' . $registrarPrefix : '');
                if ($profile === 'PL') {
                    $prefix = trim($params['pl_contact_prefix'] ?? '');

                    if ($prefix !== '') {
                        $id = $prefix . $id;
                    }
                }

                $authInfoPw = epp_random_auth_pw();

                $contactParams = [
                    'id'              => $id,
                    'type'            => $contactPostalType,
                    'firstname'       => $params['firstname'] ?? '',
                    'lastname'        => $params['lastname'] ?? '',
                    'companyname'     => $params['companyname'] ?? '',
                    'address1'        => $params['address1'] ?? '',
                    'address2'        => $params['address2'] ?? '',
                    'address3'        => $params['address3'] ?? '',
                    'city'            => $params['city'] ?? '',
                    'state'           => $params['state'] ?? '',
                    'postcode'        => $params['postcode'] ?? '',
                    'country'         => $params['countrycode'] ?? $params['country'] ?? '',
                    'fullphonenumber' => $params['fullphonenumber'] ?? '',
                    'email'           => $params['email'] ?? '',
                    'authInfoPw'      => $authInfoPw,
                    // RoTLD registrant fields (WHMCS built-in .ro additional fields)
                    'additionalfields' => ($profile === 'RO') ? ($params['additionalfields'] ?? []) : [],
                    // EU-only extras
                    'euType'    => ($profile === 'EU') ? $contactType : null,
                    // SE-only extras
                    'orgno'  => ($profile === 'SE') ? ($params['additionalfields']['NIN'] ?? null) : null,
                    'vatno'  => ($profile === 'SE') ? ($params['additionalfields']['VAT'] ?? null) : null,
                    // LV-only extras
                    'regNr'  => ($profile === 'LV') ? ($params['additionalfields']['NIN'] ?? null) : null,
                    'vatNr'  => ($profile === 'LV') ? ($params['additionalfields']['VAT'] ?? null) : null,
                    // HR / GE / SI extras
                    'nin' => in_array($profile, ['HR', 'GE'], true)
                        ? ($params['additionalfields']['NIN'] ?? null)
                        : null,
                    'nin_type' => ($profile === 'SI')
                        ? (trim((string)($params['companyname'] ?? '')) !== '' ? 'org' : 'person')
                        : (($profile === 'HR') ? ($params['additionalfields']['NIN Type'] ?? null) : null),
                    // PT-only extras
                    'vat' => ($profile === 'PT') ? ($params['additionalfields']['VAT'] ?? null) : null,
                    'validated' => null,
                    'validatedDate' => null,
                ];
                if ($profile === 'PT') {
                    $contactParams = array_replace($contactParams, epp_getPtValidation($contactParams, $params, 'registrant'));
                }
                $contactCreate = $epp->contactCreate($contactParams);

                if (!empty($contactCreate['error'])) {
                    throw new \Exception((string)$contactCreate['error']);
                }
                
                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'RegisterDomain', ['domain' => $domain, 'step' => 'contactCreate'], $contactCreate);
                }

                $createdId = $contactCreate['id'] ?? $id;
                $contacts[$i + 1] = $createdId;
            }
        } else {
            $registrarPrefix = strtoupper(trim((string)($params['registrarprefix'] ?? '')));
            $contacts[1] = strtoupper(epp_random_contact_id()) . ($registrarPrefix !== '' ? '-' . $registrarPrefix : '');
        }

        $profile = $params['registry_profile'] ?? 'generic';
        if (!epp_isHostAttr($params) && !in_array($profile, ['EU', 'HR', 'LV', 'GE'], true)) {
            foreach (['ns1','ns2','ns3','ns4','ns5'] as $nsKey) {
                if (empty($params[$nsKey])) {
                    continue;
                }

                $hostname = (string)$params[$nsKey];
                $hostname = function_exists('idn_to_ascii')
                    ? (idn_to_ascii($hostname, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $hostname)
                    : $hostname;

                $hostCheck = $epp->hostCheck([
                    'hostname' => $hostname,
                ]);

                if (!empty($hostCheck['error'])) {
                    throw new \Exception((string)$hostCheck['error']);
                }
                
                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'RegisterDomain', ['domain' => $domain, 'step' => 'hostCheck'], $hostCheck);
                }

                $items = $hostCheck['hosts'] ?? [];
                $item  = reset($items);

                if (!$item) {
                    continue;
                }

                $avail = filter_var($item['avail'] ?? false, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
                $avail = $avail ?? ((int)($item['avail'] ?? 0) === 1);

                if (!$avail) {
                    continue;
                }

                $hostCreate = $epp->hostCreate([
                    'hostname' => $hostname,
                ]);

                if (!empty($hostCreate['error'])) {
                    throw new \Exception((string)$hostCreate['error']);
                }

                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'RegisterDomain', ['domain' => $domain, 'step' => 'hostCreate'], $hostCreate);
                }
            }
        }

        $period     = (int)($params['regperiod'] ?? 1);
        
        $nss = [];
        if (epp_isHostAttr($params) || in_array($profile, ['EU', 'HR', 'LV', 'GE'], true)) {
            foreach (['ns1','ns2','ns3','ns4','ns5'] as $k) {
                $host = (string)($params[$k] ?? '');
                if ($host === '') {
                    continue;
                }

                $host = function_exists('idn_to_ascii')
                    ? (idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $host)
                    : $host;

                $ns = ['hostName' => $host];

                if (preg_match('/\.(eu|hr|ge|lv)$/i', $host)) {
                    $a = @dns_get_record($host, DNS_A);
                    if (!empty($a[0]['ip'])) {
                        $ns['ipv4'] = $a[0]['ip'];
                    }

                    $aaaa = @dns_get_record($host, DNS_AAAA);
                    if (!empty($aaaa[0]['ipv6'])) {
                        $ns['ipv6'] = $aaaa[0]['ipv6'];
                    }
                }

                $nss[] = $ns;
            }
        } else {
            foreach (['ns1','ns2','ns3','ns4','ns5'] as $k) {
                $hostname = (string)($params[$k] ?? '');
                if ($hostname === '') {
                    continue;
                }

                $hostname = function_exists('idn_to_ascii')
                    ? (idn_to_ascii($hostname, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $hostname)
                    : $hostname;

                $nss[] = $hostname;
            }
        }

        $authInfoPw = epp_random_auth_pw();

        $payload = [
            'domainname' => $domain,
            'period'     => $period,
            'nss'        => $nss,
            'authInfoPw' => $authInfoPw,
        ];

        if (!epp_isMinDataSet($params)) {
            $payload['registrant'] = $contacts[1] ?? null;

            $mapIndex = [
                'admin'   => 2,
                'tech'    => 3,
                'billing' => 4,
            ];

            if (in_array('tech', $contactTypes, true) && !in_array('admin', $contactTypes, true) && !in_array('billing', $contactTypes, true)) {
                $mapIndex['tech'] = 2;
            }

            $contactsPayload = [];

            foreach (['admin','tech','billing'] as $role) {
                if (!in_array($role, $contactTypes, true)) {
                    continue;
                }

                $idx = $mapIndex[$role] ?? null;
                if ($idx && !empty($contacts[$idx])) {
                    $contactsPayload[$role] = $contacts[$idx];
                }
            }

            if ($profile === 'EU') {
                $euridBilling = trim($params['eurid_billing_contact'] ?? '');
                if ($euridBilling !== '') {
                    $contactsPayload['billing'] = $euridBilling;
                }
            }

            if (!empty($contactsPayload)) {
                $payload['contacts'] = $contactsPayload;
            }
        }

        if ($gtldEnabled && $feeExtensionEnabled) {
            try {
                $fee = $epp->domainCheckFee([
                    'domainname' => $domain,
                    'currency'   => $currencyCode,
                    'command'    => 'create',
                    'years'      => (int)($params['regperiod'] ?? 1),
                ]);

                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'RegisterDomain', ['domain' => $domain, 'step' => 'domainCheckFee'], $fee);
                }

                if (empty($fee['error'])) {
                    $feeClass = strtolower(trim((string)($fee['feeClass'] ?? '')));
                    $feeDomains = $fee['domains'] ?? [];
                    if (is_array($feeDomains) && !empty($feeDomains)) {
                        $first = reset($feeDomains);
                        if (is_array($first) && isset($first['feeClass'])) {
                            $feeClass = strtolower(trim((string)$first['feeClass']));
                        }
                    }

                    if ($feeClass === 'premium' && empty($params['premiumEnabled'])) {
                        throw new \Exception('Premium domain detected but premium domains are not enabled.');
                    }
                }
            } catch (\Throwable $e) {
                if (stripos($e->getMessage(), 'Premium domain detected') !== false) {
                    throw $e;
                }
            }
        }

        $claimsPeriodActive = !empty($params['tmch_claims_period_active']);
        if ($claimsPeriodActive) {
            $domainKey = strtolower($params['sld'] . '.' . ltrim($params['tld'], '.'));

            $tmch = $_SESSION['namingo_tmch_claims'][$domainKey] ?? null;

            if (!empty($tmch) && !empty($tmch['noticeID']) && !empty($tmch['notAfter'])) {
                $payload['noticeID'] = $tmch['noticeID'];
                $payload['notAfter'] = $tmch['notAfter'];
                $payload['acceptedDate'] = gmdate('Y-m-d\TH:i:s') . '.0Z';

                unset($_SESSION['namingo_tmch_claims'][$domainKey]);

                if (empty($_SESSION['namingo_tmch_claims'])) {
                    unset($_SESSION['namingo_tmch_claims']);
                }

                $domainCreateClaims = $epp->domainCreateClaims($payload);

                if (!empty($domainCreateClaims['error'])) {
                    throw new \Exception((string)$domainCreateClaims['error']);
                }

                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'RegisterDomain', ['domain' => $domain, 'step' => 'domainCreateClaims'], $domainCreateClaims);
                }
            } else {
                throw new \Exception(
                    'TMCH Claims Notice is missing or expired for domain: ' . $domain
                );
            }
        } else {
            $domainCreate = $epp->domainCreate($payload);

            if (!empty($domainCreate['error'])) {
                throw new \Exception((string)$domainCreate['error']);
            }

            if ($profile === 'GE' && trim((string)($params['companyname'] ?? '')) === '') {
                $clTRID = str_replace('.', '', round(microtime(1), 3));

                $xml = array(
                    'xml' => '<?xml version="1.0" encoding="UTF-8"?>
                        <epp xmlns="urn:ietf:params:xml:ns:epp-1.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:ietf:params:xml:ns:epp-1.0 epp-1.0.xsd">
                           <command>
                              <update>
                                 <domain:update xmlns:domain="urn:ietf:params:xml:ns:domain-1.0" xsi:schemaLocation="urn:ietf:params:xml:ns:domain-1.0 domain-1.0.xsd">
                                    <domain:name>'.$domain.'</domain:name>
                                    <domain:add>
                                       <domain:status s="hiddenInWhoIs" lang="en" />
                                    </domain:add>
                                 </domain:update>
                              </update>
                            <clTRID>'.$clTRID.'</clTRID>
                          </command>
                        </epp>');
                $rawXml = $epp->rawXml($xml);

                if (isset($rawXml['error'])) {
                    throw new \Exception('GE privacy update failed: ' . $rawXml['error']);
                }

                Capsule::table('tbldomains')
                        ->where('id', (int) $params['domainid'])
                        ->update(['idprotection' => 1]);

                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'GEPrivacy', ['domain' => $domain, 'step' => 'GE rawXml'], $rawXml);
                }
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'RegisterDomain', ['domain' => $domain, 'step' => 'domainCreate'], $domainCreate);
            }
        }

        if (!empty($params['gtld'])) {
            if (!Capsule::table('tbladdonmodules')->where('module', 'namingo_registrar')->exists()) {
                logModuleCall('epp', 'precheck', 'Required module is not active', ['missing_module' => 'namingo_registrar'], '');
            } else {
                $contactIds = epp_insertContacts($params, $contacts);
                epp_insertDomain($params, $contactIds, epp_registryDates($domainCreateClaims ?? $domainCreate));
            }
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_RenewDomain(array $params = [])
{
    $profile = $params['registry_profile'] ?? 'generic';
    if ($profile === 'LV') {
        return [];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $domainRenew = $epp->domainRenew([
            'domainname' => $domain,
            'regperiod'  => $params['regperiod'],
        ]);

        if (isset($domainRenew['error'])) {
            throw new \Exception($domainRenew['error']);
        }

        if (!empty($params['gtld']) && (int)($domainRenew['code'] ?? 0) === 1000) {
            // A local write failure must not cause WHMCS to retry a paid renewal.
            try {
                $dates = epp_registryDates($domainRenew);
                $dates['renewedDate'] = gmdate('Y-m-d H:i:s');
                $dates['lastupdate'] ??= $dates['renewedDate'];
                Capsule::table('namingo_domain')->where('name', $domain)->update($dates);
            } catch (\Throwable $e) {
                error_log("EPP renewal succeeded for {$domain}, but Namingo dates could not be saved. Run domain sync.");
            }
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'RenewDomain', ['domain' => $domain, 'step' => 'domainRenew'], $domainRenew);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_TransferDomain(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $profile = $params['registry_profile'] ?? 'generic';
        if ($profile === 'FR') {
            $domainInfo = $epp->domainInfo([
                'domainname' => $domain,
            ]);

            if (isset($domainInfo['error'])) {
                throw new \Exception($domainInfo['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'TransferDomain', ['domain' => $domain, 'step' => 'domainInfo'], $domainInfo);
            }

            $adminId = null;
            $techId  = null;

            foreach (($domainInfo['contact'] ?? []) as $c) {
                if (($c['type'] ?? '') === 'admin') {
                    $adminId = $c['id'] ?? null;
                } elseif (($c['type'] ?? '') === 'tech') {
                    $techId = $c['id'] ?? null;
                }
            }

            $domainTransfer = $epp->domainTransfer([
                'domainname' => $domain,
                'years'      => $params['regperiod'],
                'authInfoPw' => $params['eppcode'],
                'op'         => 'request',
                'admin'      => $adminId,
                'tech'       => $techId,
            ]);
        } else {
            $domainTransfer = $epp->domainTransfer([
                'domainname' => $domain,
                'years'      => $params['regperiod'],
                'authInfoPw' => $params['eppcode'],
                'op'         => 'request',
            ]);
        }

        if (isset($domainTransfer['error'])) {
            throw new \Exception($domainTransfer['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'TransferDomain', ['domain' => $domain, 'step' => 'domainTransfer'], $domainTransfer);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_GetNameservers(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);

        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'GetNameservers', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $i = 1;
        foreach (($info['ns'] ?? []) as $ns) {
            if ($ns === '' || $ns === null) {
                continue;
            }

            $return['ns' . $i] = (string)$ns;
            $i++;
        }

        if (!empty($params['gtld'])) {
            Capsule::table('namingo_domain')->where('name', $domain)->update([
                'ns1' => $return['ns1'] ?? null,
                'ns2' => $return['ns2'] ?? null,
                'ns3' => $return['ns3'] ?? null,
                'ns4' => $return['ns4'] ?? null,
                'ns5' => $return['ns5'] ?? null,
            ]);
        }

        $statusList = $info['status'] ?? [];

        if (is_string($statusList) && $statusList !== '') {
            $statusList = [$statusList];
        } elseif (!is_array($statusList)) {
            $statusList = [];
        }

        $domainId = $params['domainid'];
        if (!empty($params['gtld'])) {
            $domainId = epp_getWhmcsDomainIdFromNamingo($params['sld'] . '.' . ltrim($params['tld'], '.'));
        }

        Capsule::table('epp_domain_status')->where('domain_id', $domainId)->delete();

        foreach ($statusList as $st) {
            $st = (string)$st;
            if ($st === '') {
                continue;
            }

            if ($st === 'pendingDelete') {
                Capsule::table('tbldomains')->where('id', $domainId)->update(['status' => 'Cancelled']);
            }

            Capsule::table('epp_domain_status')->insert([
                'domain_id' => $domainId,
                'status'    => $st,
            ]);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_GetDomainInformation(array $params = [])
{
    try {
        $epp = epp_client($params);
        $domainUtf = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domainUtf, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domainUtf)
            : $domainUtf;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);
            
        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'GetDomainInformation', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        // Nameservers
        $nameservers = [];
        $i = 1;

        foreach (($info['ns'] ?? []) as $ns) {
            if ($ns === null || $ns === '') {
                continue;
            }

            $nameservers['ns' . $i] = (string) $ns;
            $i++;
        }

        if (!empty($params['gtld'])) {
            Capsule::table('namingo_domain')->where('name', $domain)->update([
                'ns1' => $nameservers['ns1'] ?? null,
                'ns2' => $nameservers['ns2'] ?? null,
                'ns3' => $nameservers['ns3'] ?? null,
                'ns4' => $nameservers['ns4'] ?? null,
                'ns5' => $nameservers['ns5'] ?? null,
            ] + epp_registryDates($info));
        }

        // Transfer lock (clientTransferProhibited => locked)
        $transferLock = false;

        $domainId = $params['domainid'];
        if (!empty($params['gtld'])) {
            $domainId = epp_getWhmcsDomainIdFromNamingo($domainUtf);
        }

        Capsule::table('epp_domain_status')->where('domain_id', $domainId)->delete();

        $statuses = $info['status'] ?? [];
        if (!is_array($statuses)) {
            $statuses = [$statuses];
        }

        foreach ($statuses as $st) {
            $st = (string)$st;

            if (empty($st)) {
                continue;
            }

            if ($st === 'pendingDelete') {
                Capsule::table('tbldomains')
                    ->where('id', $domainId)
                    ->update(['status' => 'Cancelled']);
            }

            if (stripos($st, 'clientTransferProhibited') !== false) {
                $transferLock = true;
            }

            Capsule::table('epp_domain_status')->insert([
                'domain_id' => $domainId,
                'status'    => $st,
            ]);
        }

        $expiryDate = null;
        if (!empty($info['exDate'])) {
            $date = substr((string)$info['exDate'], 0, 10);

            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $date)) {
                $expiryDate = Carbon::createFromFormat('Y-m-d', $date);
            }
        }

        // Default
        $registrationStatus = Domain::STATUS_ACTIVE;

        foreach ($statuses as $st) {
            $st = (string)$st;

            switch ($st) {
                case 'pendingDelete':
                    $registrationStatus = Domain::STATUS_PENDING_DELETE;
                    break 2;

                case 'serverHold':
                case 'clientHold':
                    $registrationStatus = Domain::STATUS_SUSPENDED;
                    break;

                case 'expired':
                    $registrationStatus = Domain::STATUS_EXPIRED;
                    break;

                case 'inactive':
                    $registrationStatus = Domain::STATUS_INACTIVE;
                    break;

                case 'serverDeleteProhibited':
                case 'clientDeleteProhibited':
                    $registrationStatus = Domain::STATUS_ACTIVE;
                    break;
            }
        }

        $domainObj = (new Domain())
            ->setDomain($domainUtf)
            ->setNameservers($nameservers)
            ->setRegistrationStatus($registrationStatus)
            ->setTransferLock($transferLock);

        if ($expiryDate) {
            $domainObj->setExpiryDate($expiryDate);
        }

        return $domainObj;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_SaveNameservers(array $params = [])
{
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);

        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'SaveNameservers', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $current = [];
        foreach (($info['ns'] ?? []) as $ns) {
            $ns = (string)$ns;
            if ($ns !== '') {
                $current[] = $ns;
            }
        }

        $add = [];
        foreach ($params as $k => $v) {
            if (!$v) continue;
            if (!preg_match('/^ns\d$/i', $k)) continue;

            $v = (string)$v;
            $v = function_exists('idn_to_ascii')
                ? (idn_to_ascii($v, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $v)
                : $v;

            if (in_array($v, $current, true)) {
                continue;
            }

            $add[$k] = $v;
        }

        $profile = $params['registry_profile'] ?? 'generic';
        if (!epp_isHostAttr($params) && !in_array($profile, ['EU', 'HR', 'LV', 'GE'], true)) {
            if (!empty($add)) {
                foreach ($add as $k => $nsName) {
                    $nsName = trim((string)$nsName);
                    if ($nsName === '') {
                        continue;
                    }

                    $hostCheck = $epp->hostCheck([
                        'hostname' => $nsName,
                    ]);

                    if (!empty($hostCheck['error'])) {
                        throw new \Exception((string)$hostCheck['error']);
                    }

                    if (!empty($params['debug_log'])) {
                        logModuleCall('epp', 'SaveNameservers', ['domain' => $domain, 'step' => 'hostCheck'], $hostCheck);
                    }

                    $items = $hostCheck['hosts'] ?? [];
                    $item  = reset($items);

                    if (!$item) {
                        continue;
                    }

                    $avail = filter_var($item['avail'] ?? false, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
                    $avail = $avail ?? ((int)($item['avail'] ?? 0) === 1);

                    if (!$avail) {
                        continue;
                    }

                    // host:create
                    $hostCreate = $epp->hostCreate([
                        'hostname' => $nsName,
                    ]);

                    if (!empty($hostCreate['error'])) {
                        throw new \Exception((string)$hostCreate['error']);
                    }
                    
                    if (!empty($params['debug_log'])) {
                        logModuleCall('epp', 'SaveNameservers', ['domain' => $domain, 'step' => 'hostCreate'], $hostCreate);
                    }
                }
            }
        }

        $final = [];
        foreach (['ns1','ns2','ns3','ns4','ns5'] as $k) {
            $hostname = (string)($params[$k] ?? '');
            if ($hostname === '') {
                continue;
            }

            $hostname = function_exists('idn_to_ascii')
                ? (idn_to_ascii($hostname, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $hostname)
                : $hostname;

            $final[] = $hostname;
        }

        if (epp_isHostAttr($params) || in_array($profile, ['EU', 'HR', 'LV', 'GE'], true)) {
            $payload = [
                'domainname' => $domain,
                'nss'        => [],
            ];

            foreach (array_values($final) as $host) {
                $ns = ['hostName' => $host];

                if (preg_match('/\.(eu|hr|ge|lv)$/i', $host)) {
                    $a = @dns_get_record($host, DNS_A);
                    if (!empty($a[0]['ip'])) {
                        $ns['ipv4'] = $a[0]['ip'];
                    }

                    $aaaa = @dns_get_record($host, DNS_AAAA);
                    if (!empty($aaaa[0]['ipv6'])) {
                        $ns['ipv6'] = $aaaa[0]['ipv6'];
                    }
                }

                $payload['nss'][] = $ns;
            }

            $domainUpdateNS = $epp->domainUpdateNS($payload);
        } else {
            $payload = ['domainname' => $domain];

            foreach (array_values($final) as $idx => $host) {
                $payload['ns' . ($idx + 1)] = $host;
            }

            $domainUpdateNS = $epp->domainUpdateNS($payload);
        }

        if (!empty($domainUpdateNS['error'])) {
            throw new \Exception((string)$domainUpdateNS['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'SaveNameservers', ['domain' => $domain, 'step' => 'domainUpdateNS'], $domainUpdateNS);
        }

        if (!empty($params['gtld'])) {
            Capsule::table('namingo_domain')->where('name', $domain)->update([
                'ns1' => $params['ns1'] ?? null,
                'ns2' => $params['ns2'] ?? null,
                'ns3' => $params['ns3'] ?? null,
                'ns4' => $params['ns4'] ?? null,
                'ns5' => $params['ns5'] ?? null,
            ]);
        }

        return ['success' => true];
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_CheckAvailability(array $params = [])
{
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $searchTerm         = trim((string) ($params['searchTerm'] ?? ''));
        $punyCodeSearchTerm = trim((string) ($params['punyCodeSearchTerm'] ?? ''));
        $tldsToInclude      = (array)  ($params['tldsToInclude'] ?? []);
        $isIdnDomain        = (bool)   ($params['isIdnDomain'] ?? false);

        $label = $isIdnDomain && $punyCodeSearchTerm ? $punyCodeSearchTerm : $searchTerm;
        $label = ltrim(strtolower($label), '.');

        $results = new ResultsList();
        $currencyCode = 'USD';

        try {
            $currency = Capsule::table('tblcurrencies')
                ->where('default', 1)
                ->first();

            if ($currency && !empty($currency->code)) {
                $currencyCode = $currency->code;
            }
        } catch (\Throwable $e) {
            // fallback to USD
        }
        $premiumEnabled = !empty($params['premiumEnabled']);
        $gtldEnabled         = !empty($params['gtld']);
        $feeExtensionEnabled = !empty($params['enable_fee_extension']);

        foreach ($tldsToInclude as $tld) {
            $tld = ltrim(strtolower((string) $tld), '.');
            if ($tld === '' || $label === '') {
                continue;
            }

            $fqdn = $label . '.' . $tld;
            $fqdn = function_exists('idn_to_ascii')
                ? (idn_to_ascii($fqdn, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $fqdn)
                : $fqdn;

            $claimsPeriodActive = !empty($params['tmch_claims_period_active']);
            if ($claimsPeriodActive) {
                $domainCheck = $epp->domainCheckClaims([
                    'domainname' => $fqdn,
                ]);

                if (!empty($domainCheck['error'])) {
                    throw new \Exception((string)$domainCheck['error']);
                }

                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'CheckAvailability', ['domain' => $domain, 'step' => 'domainCheckClaims'], $domainCheck);
                }

                $status   = isset($domainCheck['status'][0]) ? (string)$domainCheck['status'][0] : null;
                $claimKey = isset($domainCheck['claimKey'][0]) ? (string)$domainCheck['claimKey'][0] : null;
                $hasClaims = !empty($claimKey);

                if ($hasClaims) {
                    $domainKey = strtolower($label . '.' . $tld);
                    $_SESSION['namingo_tmch_claims'][$domainKey] = [
                        'hasClaims' => true,
                        'lookupKey' => $claimKey,
                    ];

                    $avail = ((int)$status === 1);
                } else {
                    $domainCheck = $epp->domainCheck([
                        'domains' => [$fqdn],
                    ]);
                    
                    if (!empty($domainCheck['error'])) {
                        throw new \Exception((string)$domainCheck['error']);
                    }

                    if (!empty($params['debug_log'])) {
                        logModuleCall('epp', 'CheckAvailability', ['domain' => $domain, 'step' => 'domainCheck'], $domainCheck);
                    }

                    $domains = $domainCheck['domains'] ?? null;
                    $item = null;

                    if (is_array($domains)) {
                        if (isset($domains[$fqdn]) && is_array($domains[$fqdn])) {
                            $item = $domains[$fqdn];
                        } else {
                            $first = reset($domains);
                            if (is_array($first)) {
                                $item = $first;
                            }
                        }
                    }

                    if (!$item) {
                        throw new \Exception('Domain check failed: empty response');
                    }

                    $avail = (int)filter_var($item['avail'] ?? false, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
                    $avail = $avail ?: ((int)($item['avail'] ?? 0) === 1);

                    $reason = (string)($item['reason'] ?? '');
                }
            } else {
                $domainCheck = $epp->domainCheck([
                    'domains' => [$fqdn],
                ]);

                if (!empty($domainCheck['error'])) {
                    throw new \Exception((string)$domainCheck['error']);
                }

                if (!empty($params['debug_log'])) {
                    logModuleCall('epp', 'CheckAvailability', ['domain' => $domain, 'step' => 'domainCheck'], $domainCheck);
                }

                $domains = $domainCheck['domains'] ?? null;
                $item = null;

                if (is_array($domains)) {
                    if (isset($domains[$fqdn]) && is_array($domains[$fqdn])) {
                        $item = $domains[$fqdn];
                    } else {
                        $first = reset($domains);
                        if (is_array($first)) {
                            $item = $first;
                        }
                    }
                }

                if (!$item) {
                    throw new \Exception('Domain check failed: empty response');
                }

                $avail = (int)filter_var($item['avail'] ?? false, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
                $avail = $avail ?: ((int)($item['avail'] ?? 0) === 1);

                $reason = (string)($item['reason'] ?? '');
            }

            $searchResult = new SearchResult($label, $tld);

            if ((int)$avail === 1) {
                $searchResult->setStatus(SearchResult::STATUS_NOT_REGISTERED);
            } else {
                $searchResult->setStatus(SearchResult::STATUS_REGISTERED);
            }

            if (
                (int)$avail === 1 &&
                $premiumEnabled &&
                $gtldEnabled &&
                $feeExtensionEnabled
            ) {
                try {
                    $domainCheckFee = $epp->domainCheckFee([
                        'domainname' => $fqdn,
                        'currency' => $currencyCode,
                        'command'    => 'create',
                        'years'      => 1,
                    ]);

                    if (empty($domainCheckFee['error'])) {
                        if (!empty($params['debug_log'])) {
                            logModuleCall('epp', 'CheckAvailability', ['domain' => $domain, 'step' => 'domainCheckFee', 'fqdn' => $fqdn], $domainCheckFee);
                        }

                        $feeClass = strtolower(trim((string)($domainCheckFee['feeClass'] ?? '')));
                        $feeAmount = (float)($domainCheckFee['feeAmount'] ?? 0);
                        $feeCurrency = (string)($domainCheckFee['currency'] ?? $currencyCode);

                        $feeDomains = $domainCheckFee['domains'] ?? [];
                        if (is_array($feeDomains) && !empty($feeDomains)) {
                            $firstFee = reset($feeDomains);
                            if (is_array($firstFee)) {
                                $feeClass    = strtolower(trim((string)($firstFee['feeClass'] ?? $feeClass)));
                                $feeAmount   = (float)($firstFee['feeAmount'] ?? $feeAmount);
                                $feeCurrency = (string)($firstFee['currency'] ?? $feeCurrency);
                            }
                        }

                        if ($feeClass === 'premium') {
                            $feeAmount *= 1 + \WHMCS\Domains\Pricing\Premium::markupForCost($feeAmount) / 100;

                            $searchResult->setPremiumDomain(true);
                            $searchResult->setPremiumCostPricing([
                                'register'      => $feeAmount,
                                'renew'         => $feeAmount,
                                'transfer'      => $feeAmount,
                                'CurrencyCode'  => $feeCurrency,
                            ]);
                        }
                    }
                } catch (\Throwable $e) {
                    // Ignore
                }
            }

            $results->append($searchResult);
        }

        return $results;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_GetRegistrarLock(array $params = [])
{
    $return = 'unlocked';
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);
            
        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'GetRegistrarLock', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $statusList = $info['status'] ?? [];
        if (is_string($statusList) && $statusList !== '') {
            $statusList = [$statusList];
        } elseif (!is_array($statusList)) {
            $statusList = [];
        }

        foreach ($statusList as $st) {
            $st = (string)$st;
            if ($st === '') {
                continue;
            }

            if (preg_match('/client(Transfer|Delete|Update)Prohibited/i', $st)) {
                $return = 'locked';
                break;
            }
        }

        return $return;
    } catch (\Throwable $e) {
        return 'locked';
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_SaveRegistrarLock(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);
            
        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'SaveRegistrarLock', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $statuses = $info['status'] ?? [];
        if (!is_array($statuses)) {
            $statuses = [$statuses];
        }

        $status = [];
        foreach ($statuses as $st) {
            $st = (string)$st;
            if ($st === '') {
                continue;
            }

            if (!preg_match('/^client.+Prohibited$/i', $st)) {
                continue;
            }

            $status[$st] = true;
        }

        $add = [];
        $rem = [];

        $profile = $params['registry_profile'] ?? 'generic';
        $lockStatuses = ['clientDeleteProhibited', 'clientTransferProhibited'];

        if ($profile === 'GE') {
            $lockStatuses = ['clientTransferProhibited', 'clientUpdateProhibited'];
        }

        foreach ($lockStatuses as $st) {
            if (($params['lockenabled'] ?? '') === 'locked') {
                if (!isset($status[$st])) {
                    $add[] = $st;
                }
            } else {
                if (isset($status[$st])) {
                    $rem[] = $st;
                }
            }
        }

        foreach ($rem as $st) {
            $resp = $epp->domainUpdateStatus([
                'domainname' => $domain,
                'command'    => 'rem',
                'status'     => $st,
            ]);

            if (!empty($resp['error'])) {
                throw new \Exception((string)$resp['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'SaveRegistrarLock', ['domain' => $domain, 'step' => 'domainUpdateStatus'], $resp);
            }
        }

        foreach ($add as $st) {
            $resp = $epp->domainUpdateStatus([
                'domainname' => $domain,
                'command'    => 'add',
                'status'     => $st,
            ]);

            if (!empty($resp['error'])) {
                throw new \Exception((string)$resp['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'SaveRegistrarLock', ['domain' => $domain, 'step' => 'domainUpdateStatus'], $resp);
            }
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_GetContactDetails(array $params = [])
{
    if (epp_isMinDataSet($params)) {
        return epp_GetContactDetailsFromDb($params);
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);
            
        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'GetContactDetails', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $contactMap = [];
        foreach (($info['contact'] ?? []) as $row) {
            if (!is_array($row)) continue;

            $type = $row['type'] ?? null;
            $id   = $row['id'] ?? null;

            if ($type && $id) {
                $contactMap[$type] = $id;
            }
        }

        $dcontact = array_filter([
            'registrant' => $info['registrant'] ?? null,
            'admin'      => $contactMap['admin'] ?? null,
            'tech'       => $contactMap['tech'] ?? null,
            'billing'    => $contactMap['billing'] ?? null,
        ], fn($v) => !empty($v));

        $contact = [];
        foreach (array_unique(array_values($dcontact)) as $id) {
            $contactInfo = $epp->contactInfo(['contact' => $id]);

            $contact[$id] = [
                'Name'              => $contactInfo['name']   ?? '',
                'Organization'      => $contactInfo['org']    ?? '',
                'Street 1'          => $contactInfo['street1']?? '',
                'Street 2'          => $contactInfo['street2']?? '',
                'Street 3'          => $contactInfo['street3']?? '',
                'City'              => $contactInfo['city']   ?? '',
                'State or Province' => $contactInfo['state']  ?? '',
                'Postal Code'       => $contactInfo['postal'] ?? '',
                'Country Code'      => $contactInfo['country'] ?? '',
                'Phone'             => $contactInfo['voice']  ?? '',
                'Fax'               => $contactInfo['fax']    ?? '',
                'Email'             => $contactInfo['email']  ?? '',
            ];
        }

        $typeMap = [
            'registrant' => 'Registrant',
            'admin'      => 'Administrator',
            'tech'       => 'Technical',
            'billing'    => 'Billing',
        ];

        foreach ($dcontact as $type => $id) {
            if (!isset($typeMap[$type], $contact[$id])) {
                continue;
            }

            $return[$typeMap[$type]] = $contact[$id];
        }
        
        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_SaveContactDetails(array $params = [])
{
    if (($params['registry_profile'] ?? 'generic') === 'PT' && epp_isMinDataSet($params)) {
        return ['error' => 'PT contact updates require the full contact data set.'];
    }
    if (epp_isMinDataSet($params)) {
        return epp_SaveRegistrantContactToDb($params);
    }

    $return = [];
    try {
        $profile = $params['registry_profile'] ?? 'generic';
        $contactPostalType = ($params['contact_postal_type'] ?? 'int') === 'loc' ? 'loc' : 'int';

        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);

        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'SaveContactDetails', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $dcontact = [];

        if (!empty($info['registrant'])) {
            $dcontact['registrant'] = (string)$info['registrant'];
        }

        $contacts = $info['contact'] ?? [];
        if (!is_array($contacts)) {
            $contacts = [];
        }

        foreach ($contacts as $row) {
            if (!is_array($row)) {
                continue;
            }

            $type = (string)($row['type'] ?? '');
            $cid  = (string)($row['id'] ?? '');

            if ($type === '' || $cid === '') {
                continue;
            }

            if (in_array($type, ['admin','tech','billing'], true)) {
                $dcontact[$type] = $cid;
            }
        }

        foreach($dcontact as $type => $id) {
            $a = array();
            if ($type == 'registrant') {
                $a = $params['contactdetails']['Registrant'];
            }
            elseif ($type == 'admin') {
                $a = $params['contactdetails']['Administrator'];
            }
            elseif ($type == 'tech') {
                $a = $params['contactdetails']['Technical'];
            }
            elseif ($type == 'billing') {
                $a = $params['contactdetails']['Billing'];
            }

            if (empty($a)) {
                continue;
            }

            $name = ($a['Name'] ? $a['Name'] : $a['Full Name']);
            [$firstName, $lastName] = array_pad(preg_split('/\s+/', trim($name), 2), 2, '');
            $org = ($a['Organization'] ? $a['Organization'] : $a['Organisation Name']);
            $street1 = ($a['Street 1'] ? $a['Street 1'] : $a['Address 1']);
            $street2 = ($a['Street 2'] ? $a['Street 2'] : $a['Address 2']);
            $street3 = ($a['Street 3'] ? $a['Street 3'] : $a['Address 3']);
            $sp = ($a['State or Province'] ? $a['State or Province'] : $a['State']);
            $pc = ($a['Postal Code'] ? $a['Postal Code'] : $a['Postcode']);
            $cc = ($a['Country Code'] ? $a['Country Code'] : $a['Country']);

            $contactParams = [
                'id'               => $id,
                'type'             => $contactPostalType,
                'firstname'        => $firstName,
                'lastname'         => $lastName,
                'companyname'      => $org,
                'address1'         => $street1,
                'address2'         => $street2,
                'address3'         => $street3,
                'city'             => $a['City'],
                'state'            => $sp,
                'postcode'         => $pc,
                'country'          => $cc,
                'fullphonenumber'  => $a['Phone'],
                'email'            => $a['Email'],
                'validated'        => null,
                'validatedDate'    => null,
            ];
            if ($profile === 'PT') {
                // PT contact:update does not change VAT; bind the approval to the existing registry value.
                $registryContact = $epp->contactInfo(['contact' => $id]);
                if (!empty($registryContact['error']) || !isset($registryContact['vat'])) {
                    throw new \RuntimeException('Cannot verify the existing PT contact VAT.');
                }
                $contactParams['vat'] = $registryContact['vat'];
                $contactParams = array_replace($contactParams, epp_getPtValidation($contactParams, $params, $type));
            }
            $contactUpdate = $epp->contactUpdate($contactParams);

            if (isset($contactUpdate['error'])) {
                throw new \Exception((string)$contactUpdate['error']);
            }

            // Keep Namingo's local contact copy in sync with the registry.
            if (!empty($params['gtld'])) {
                Capsule::table('namingo_contact')
                    ->where('identifier', $id)
                    ->update([
                        'name'    => trim($name),
                        'org'     => $org,
                        'street1' => $street1,
                        'street2' => $street2,
                        'street3' => $street3,
                        'city'    => $a['City'],
                        'sp'      => $sp,
                        'pc'      => $pc,
                        'cc'      => $cc,
                        'voice'   => $a['Phone'],
                        'email'   => $a['Email'],
                    ]);

                if ($type === 'registrant') {
                    Capsule::table('namingo_domain')
                        ->where('name', $domain)
                        ->update([
                            'lastupdate' => Carbon::now()->toDateTimeString(),
                        ]);
                }
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'SaveContactDetails', ['domain' => $domain, 'step' => 'contactUpdate'], $contactUpdate);
            }
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_IDProtectToggle(array $params = [])
{
    if (epp_isMinDataSet($params)) {
        return ['success' => true];
    }

    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $flag = empty($params['idprotection']) ? 1 : 0;
        $profile = $params['registry_profile'] ?? 'generic';
        $contactPostalType = ($params['contact_postal_type'] ?? 'int') === 'loc'
            ? 'loc'
            : 'int';

        /**
         * GE: privacy is domain-level (hiddenInWhoIs)
         */
        if ($profile === 'GE') {
            $enable = empty($params['idprotection']);
            $clTRID  = str_replace('.', '', round(microtime(true), 3));

            $xml = [
                'xml' => '<?xml version="1.0" encoding="UTF-8" standalone="no"?>
        <epp xmlns="urn:ietf:params:xml:ns:epp-1.0"
             xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
             xsi:schemaLocation="urn:ietf:params:xml:ns:epp-1.0 epp-1.0.xsd">
          <command>
            <update>
              <domain:update xmlns:domain="urn:ietf:params:xml:ns:domain-1.0">
                <domain:name>'.$domain.'</domain:name>
                '.($enable
                    ? '<domain:add><domain:status s="hiddenInWhoIs" lang="en"/></domain:add>'
                    : '<domain:rem><domain:status s="hiddenInWhoIs" lang="en"/></domain:rem>'
                ).'
              </domain:update>
            </update>
            <clTRID>'.$clTRID.'</clTRID>
          </command>
        </epp>'
            ];

            $rawXml = $epp->rawXml($xml);

            if (isset($rawXml['error'])) {
                throw new \Exception($rawXml['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'IDProtectToggle', ['domain' => $domain, 'step' => 'GE rawXml'], $rawXml);
            }

            return ['success' => true];
        }

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);

        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'IDProtectToggle', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $dcontact = [];
        if (!empty($info['registrant'])) {
            $dcontact['registrant'] = (string)$info['registrant'];
        }

        $rows = $info['contact'] ?? [];
        if (is_array($rows)) {
            foreach ($rows as $row) {
                if (!is_array($row)) continue;

                $type = (string)($row['type'] ?? '');
                $id   = (string)($row['id'] ?? '');

                if ($type === '' || $id === '') continue;

                $dcontact[$type] = $id;
            }
        }

        $contact = [];
        foreach ($dcontact as $id) {
            if (isset($contact[$id])) {
                continue;
            }

            $clTRID = str_replace('.', '', round(microtime(1), 3));

            $xml = array(
                'xml' => '<?xml version="1.0" encoding="UTF-8" standalone="no"?>
        <epp xmlns="urn:ietf:params:xml:ns:epp-1.0"
             xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
             xsi:schemaLocation="urn:ietf:params:xml:ns:epp-1.0 epp-1.0.xsd">
          <command>
            <update>
              <contact:update xmlns:contact="urn:ietf:params:xml:ns:contact-1.0">
                <contact:id>'.$id.'</contact:id>
                <contact:chg>
                  <contact:disclose flag="'.$flag.'">
                    <contact:name type="'.$contactPostalType.'"/>
                    <contact:addr type="'.$contactPostalType.'"/>
                    <contact:voice/>
                    <contact:fax/>
                    <contact:email/>
                  </contact:disclose>
                </contact:chg>
              </contact:update>
            </update>
            <clTRID>'.$clTRID.'</clTRID>
          </command>
        </epp>
        ');
            $rawXml = $epp->rawXml($xml);
            
            if (isset($rawXml['error'])) {
                throw new \Exception($rawXml['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'IDProtectToggle', ['domain' => $domain, 'step' => 'rawXml'], $rawXml);
            }
        }

        return ['success' => true];
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_GetEPPCode(array $params = [])
{
    if (($params['registry_profile'] ?? 'generic') === 'RO') {
        return ['error' => 'RoTLD registrar-transfer keys must be generated by the domain holder at https://www.rotld.ro/domadmin. The domain password is not a transfer key.'];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        if (!empty($params['set_authinfo_on_info'])) {
            $eppcode = epp_random_auth_pw();

            $info = $epp->domainUpdateAuthinfo([
                'domainname' => $domain,
                'authInfo'   => $eppcode,
            ]);
            
            if (isset($info['error'])) {
                throw new \Exception($info['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'GetEPPCode', ['domain' => $domain, 'step' => 'domainUpdateAuthinfo'], $info);
            }
        } else {
            $info = $epp->domainInfo([
                'domainname' => $domain,
            ]);
            
            if (isset($info['error'])) {
                throw new \Exception($info['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'GetEPPCode', ['domain' => $domain, 'step' => 'domainInfo'], $info);
            }

            $eppcode = $info['authInfo'];
        }

        return array('eppcode' => $eppcode);
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_RegisterNameserver(array $params = [])
{
    if (epp_isHostAttr($params)) {
        return ['error' => 'Host object operations are unavailable when Nameserver Mode is hostAttr. Change the domain nameservers instead.'];
    }

    if (in_array($params['registry_profile'] ?? 'generic', ['EU', 'HR', 'GE', 'LV'], true)) {
        return [];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $nameserver = function_exists('idn_to_ascii')
            ? (idn_to_ascii($params['nameserver'], IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $params['nameserver'])
            : $params['nameserver'];

        $hostCheck = $epp->hostCheck([
            'hostname' => $nameserver,
        ]);

        if (isset($hostCheck['error'])) {
            throw new \Exception($hostCheck['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'RegisterNameserver', ['hostname' => $nameserver, 'step' => 'hostCheck'], $hostCheck);
        }

        $first = reset($hostCheck['hosts']);

        if (!$first) {
            throw new \Exception('Host check returned no results');
        }

        $label = $first['name'] ?? $first['id'] ?? 'unknown';

        $avail = filter_var($first['avail'] ?? false, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
        $avail = $avail ?? ((int)($first['avail'] ?? 0) === 1);

        if (!$avail) {
            $reason = $first['reason'] ?? 'no reason given';
            throw new \Exception($label . ' ' . $reason);
        }

        $hostCreate = $epp->hostCreate([
            'hostname'  => $nameserver,
            'ipaddress' => $params['ipaddress'],
        ]);

        if (isset($hostCreate['error'])) {
            throw new \Exception($hostCreate['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'RegisterNameserver', ['hostname' => $nameserver, 'step' => 'hostCreate'], $hostCreate);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_ModifyNameserver(array $params = [])
{
    if (epp_isHostAttr($params)) {
        return ['error' => 'Host object operations are unavailable when Nameserver Mode is hostAttr. Change the domain nameservers instead.'];
    }

    if (in_array($params['registry_profile'] ?? 'generic', ['EU', 'HR', 'GE', 'LV'], true)) {
        return [];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $nameserver = function_exists('idn_to_ascii')
            ? (idn_to_ascii($params['nameserver'], IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $params['nameserver'])
            : $params['nameserver'];

        $hostUpdate = $epp->hostUpdate([
            'hostname'          => $nameserver,
            'currentipaddress'  => $params['currentipaddress'],
            'newipaddress'      => $params['newipaddress'],
        ]);

        if (isset($hostUpdate['error'])) {
            throw new \Exception($hostUpdate['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'ModifyNameserver', ['hostname' => $nameserver, 'step' => 'hostUpdate'], $hostUpdate);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_DeleteNameserver(array $params = [])
{
    if (epp_isHostAttr($params)) {
        return ['error' => 'Host object operations are unavailable when Nameserver Mode is hostAttr. Change the domain nameservers instead.'];
    }

    if (in_array($params['registry_profile'] ?? 'generic', ['EU', 'HR', 'GE', 'LV'], true)) {
        return [];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $nameserver = function_exists('idn_to_ascii')
            ? (idn_to_ascii($params['nameserver'], IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $params['nameserver'])
            : $params['nameserver'];

        $hostDelete = $epp->hostDelete([
            'hostname' => $nameserver,
        ]);

        if (isset($hostDelete['error'])) {
            throw new \Exception($hostDelete['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'DeleteNameserver', ['hostname' => $nameserver, 'step' => 'hostDelete'], $hostDelete);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_RequestDelete(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $domainDelete = $epp->domainDelete([
            'domainname' => $domain,
        ]);

        if (isset($domainDelete['error'])) {
            throw new \Exception($domainDelete['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'RequestDelete', ['domain' => $domain, 'step' => 'domainDelete'], $domainDelete);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

/** Validate DS form data without limiting algorithms accepted by each registry. */
function epp_readDnssecDsRecord(array $data): array
{
    $record = [];
    foreach (['keyTag' => [0, 65535], 'alg' => [1, 255], 'digestType' => [1, 255]] as $field => $range) {
        $value = $data[$field] ?? null;
        if ((!is_int($value) && !is_string($value)) || !preg_match('/\A[0-9]+\z/', (string) $value)) {
            throw new \InvalidArgumentException('Invalid DNSSEC ' . $field);
        }
        if ($value < $range[0] || $value > $range[1]) {
            throw new \InvalidArgumentException('DNSSEC ' . $field . ' is out of range');
        }
        $record[$field] = (int) $value;
    }

    if (!isset($data['digest']) || !is_string($data['digest'])) {
        throw new \InvalidArgumentException('Missing or invalid DNSSEC digest');
    }
    $digest = strtoupper(preg_replace('/\s+/', '', $data['digest']));
    // Private/registry-specific digest types have no locally known length.
    if (!preg_match('/\A[0-9A-F]+\z/', $digest) || strlen($digest) % 2 !== 0) {
        throw new \InvalidArgumentException('DNSSEC digest must be a non-empty, even-length hexadecimal value');
    }

    $digestLengths = [2 => 64, 4 => 96, 6 => 64]; // SHA-256, SHA-384, SM3
    $digestType = $record['digestType'];
    if (isset($digestLengths[$digestType]) && strlen($digest) !== $digestLengths[$digestType]) {
        throw new \InvalidArgumentException('DNSSEC digest type ' . $digestType . ' requires exactly ' . $digestLengths[$digestType] . ' hexadecimal characters');
    }
    $record['digest'] = $digest;

    return $record;
}

function epp_manageDNSSECDSRecords(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        if (isset($_POST['command']) && ($_POST['command'] === 'secDNSadd')) {
            $record = epp_readDnssecDsRecord($_POST);

            $domainUpdateDNSSEC = $epp->domainUpdateDNSSEC([
                'domainname'   => $domain,
                'command'      => 'add',
                'keyTag_1'     => $record['keyTag'],
                'alg_1'        => $record['alg'],
                'digestType_1' => $record['digestType'],
                'digest_1'     => $record['digest'],
            ]);

            if (!empty($domainUpdateDNSSEC['error'])) {
                throw new \Exception((string)$domainUpdateDNSSEC['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'manageDNSSECDSRecords', ['domain' => $domain, 'step' => 'domainUpdateDNSSEC'], $domainUpdateDNSSEC);
            }
        }

        if (isset($_POST['command']) && ($_POST['command'] === 'secDNSrem')) {
            $record = epp_readDnssecDsRecord($_POST);

            $domainUpdateDNSSEC = $epp->domainUpdateDNSSEC([
                'domainname'   => $domain,
                'command'      => 'rem',
                'keyTag_1'     => $record['keyTag'],
                'alg_1'        => $record['alg'],
                'digestType_1' => $record['digestType'],
                'digest_1'     => $record['digest'],
            ]);

            if (!empty($domainUpdateDNSSEC['error'])) {
                throw new \Exception((string)$domainUpdateDNSSEC['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'manageDNSSECDSRecords', ['domain' => $domain, 'step' => 'domainUpdateDNSSEC'], $domainUpdateDNSSEC);
            }
        }
        
        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);
            
        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'manageDNSSECDSRecords', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $secDNSdsData = [];
        if (!empty($info['dsData']) && is_array($info['dsData'])) {
            $DSRecords = 'YES';
            $i = 0;

            foreach ($info['dsData'] as $dsData) {
                if (!is_array($dsData)) {
                    continue;
                }

                if (!isset($dsData['keyTag'], $dsData['alg'], $dsData['digestType'], $dsData['digest'])) {
                    continue;
                }

                $i++;
                $secDNSdsData[$i]["domainid"]   = (int) $params['domainid'];
                $secDNSdsData[$i]["keyTag"]     = (string) $dsData['keyTag'];
                $secDNSdsData[$i]["alg"]        = (int) $dsData['alg'];
                $secDNSdsData[$i]["digestType"] = (int) $dsData['digestType'];
                $secDNSdsData[$i]["digest"]     = (string) $dsData['digest'];
            }

            if ($i === 0) {
                $DSRecords = "You don't have any DS records";
            }
        } else {
            $DSRecords = "You don't have any DS records";
        }

        return [
            'templatefile' => 'manageDNSSECDSRecords',
            'requirelogin' => true,
            'vars' => [
                'DSRecords' => $DSRecords,
                'DSRecordslist' => $secDNSdsData
           ],
        ];
    } catch (\Throwable $e) {
        return [
            'templatefile' => 'manageDNSSECDSRecords',
            'requirelogin' => true,
            'vars' => [
                'error' => $e->getMessage(),
            ],
        ];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_ClientAreaCustomButtonArray()
{
    $buttonarray = array(
        Lang::Trans('DNSSEC') => 'manageDNSSECDSRecords'
    );
    
    return $buttonarray;
}

function epp_AdminCustomButtonArray(array $params = [])
{
    $domainid = $params['domainid'];
    $buttons = [];

    // Check for hold status
    $holdStatus = Capsule::table('epp_domain_status')
        ->where('domain_id', '=', $domainid)
        ->where('status', '=', 'clientHold')
        ->first();

    if (isset($holdStatus->status)) {
        $buttons['Unhold Domain'] = 'UnHoldDomain';
    } else {
        $buttons['Put Domain On Hold'] = 'OnHoldDomain';
    }

    // Check for transfer pending status
    $transferPending = Capsule::table('epp_domain_status')
        ->where('domain_id', '=', $domainid)
        ->where('status', '=', 'pendingTransfer')
        ->exists();

    if ($transferPending && ($params['registry_profile'] ?? 'generic') !== 'RO') {
        $buttons['Approve Transfer'] = 'ApproveTransfer';
        $buttons['Cancel Transfer Request'] = 'CancelTransfer';
        $buttons['Reject Transfer'] = 'RejectTransfer';
    }

    return $buttons;
}

function epp_OnHoldDomain(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);

        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'OnHoldDomain', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $statuses = $info['status'] ?? [];
        if (!is_array($statuses)) {
            $statuses = [$statuses];
        }

        $existing_status = 'ok';

        foreach ($statuses as $st) {
            $st = (string)$st;
            if ($st === '') {
                continue;
            }

            if ($st === 'clientHold') {
                $existing_status = 'clientHold';
                break;
            }

            if ($st === 'serverHold') {
                $existing_status = 'serverHold';
                break;
            }
        }

        if ($existing_status == 'ok') {
            $domainUpdateStatus = $epp->domainUpdateStatus([
                'domainname' => $domain,
                'command'    => 'add',
                'status'     => 'clientHold',
            ]);

            if (!empty($domainUpdateStatus['error'])) {
                throw new \Exception((string)$domainUpdateStatus['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'OnHoldDomain', ['domain' => $domain, 'step' => 'domainUpdateStatus'], $domainUpdateStatus);
            }
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_UnHoldDomain(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);

        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'UnHoldDomain', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        $statuses = $info['status'] ?? [];
        if (!is_array($statuses)) {
            $statuses = [$statuses];
        }

        $existing_status = 'ok';

        foreach ($statuses as $st) {
            $st = (string)$st;
            if ($st === '') {
                continue;
            }

            if ($st === 'clientHold') {
                $existing_status = 'clientHold';
                break;
            }

            if ($st === 'serverHold') {
                $existing_status = 'serverHold';
                break;
            }
        }

        if ($existing_status == 'clientHold') {
            $domainUpdateStatus = $epp->domainUpdateStatus([
                'domainname' => $domain,
                'command'    => 'rem',
                'status'     => 'clientHold',
            ]);

            if (!empty($domainUpdateStatus['error'])) {
                throw new \Exception((string)$domainUpdateStatus['error']);
            }

            if (!empty($params['debug_log'])) {
                logModuleCall('epp', 'UnHoldDomain', ['domain' => $domain, 'step' => 'domainUpdateStatus'], $domainUpdateStatus);
            }
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_ApproveTransfer($params) {
    if (($params['registry_profile'] ?? 'generic') === 'RO') {
        return ['error' => 'RoTLD transfers complete immediately; pending-transfer actions are not supported.'];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $domainTransfer = $epp->domainTransfer([
            'domainname' => $domain,
            'op'         => 'approve',
        ]);

        if (isset($domainTransfer['error'])) {
            throw new \Exception($domainTransfer['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'ApproveTransfer', ['domain' => $domain, 'step' => 'domainTransfer'], $domainTransfer);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_CancelTransfer($params) {
    if (($params['registry_profile'] ?? 'generic') === 'RO') {
        return ['error' => 'RoTLD transfers complete immediately; pending-transfer actions are not supported.'];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $domainTransfer = $epp->domainTransfer([
            'domainname' => $domain,
            'op'         => 'cancel',
        ]);

        if (isset($domainTransfer['error'])) {
            throw new \Exception($domainTransfer['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'CancelTransfer', ['domain' => $domain, 'step' => 'domainTransfer'], $domainTransfer);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_RejectTransfer($params) {
    if (($params['registry_profile'] ?? 'generic') === 'RO') {
        return ['error' => 'RoTLD transfers complete immediately; pending-transfer actions are not supported.'];
    }

    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $domainTransfer = $epp->domainTransfer([
            'domainname' => $domain,
            'op'         => 'reject',
        ]);

        if (isset($domainTransfer['error'])) {
            throw new \Exception($domainTransfer['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'RejectTransfer', ['domain' => $domain, 'step' => 'domainTransfer'], $domainTransfer);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_TransferSync(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        // RoTLD has immediate transfers and no transfer-query operation.
        if (($params['registry_profile'] ?? 'generic') === 'RO') {
            $info = $epp->domainInfo(['domainname' => $domain]);
            if (isset($info['error'])) {
                throw new \Exception($info['error']);
            }
            if (empty($params['clid']) || empty($info['clID'])) {
                throw new \Exception('Cannot confirm RoTLD transfer: missing registrar ID or sponsoring client ID.');
            }

            $completed = (string)$info['clID'] === (string)$params['clid'];
            $return = ['completed' => $completed];
            if ($completed && !empty($info['exDate'])) {
                $expiryDate = strtotime((string)$info['exDate']);
                if ($expiryDate !== false) {
                    $return['expirydate'] = date('Y-m-d', $expiryDate);
                }
            }
            return $return;
        }

        $domainTransfer = $epp->domainTransfer([
            'domainname' => $domain,
            'op'         => 'query',
        ]);

        if (isset($domainTransfer['error'])) {
            throw new \Exception($domainTransfer['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'TransferSync', ['domain' => $domain, 'step' => 'domainTransfer'], $domainTransfer);
        }

        $trStatus = $domainTransfer['trStatus'];
        $expDate = $domainTransfer['exDate'] ?? null;
        Capsule::table('tbldomains')->where('id', $params['domainid'])->update(['trstatus' => $trStatus]);

        switch ($trStatus) {
            case 'pending':
                $return['completed'] = false;
            break;
            case 'clientApproved':
            case 'serverApproved':
                $return['completed'] = true;
                if (!empty($expDate)) {
                    $return['expirydate'] = date('Y-m-d', is_numeric($expDate) ? $expDate : strtotime($expDate));
                }

                if (!empty($params['gtld'])) {
                    if (!Capsule::table('tbladdonmodules')->where('module', 'namingo_registrar')->exists()) {
                        logModuleCall('epp', 'precheck', 'Required module is not active', ['missing_module' => 'namingo_registrar'], '');
                    } else {
                        $info = $epp->domainInfo([
                            'domainname' => $domain,
                        ]);

                        if (isset($info['error'])) {
                            throw new \Exception($info['error']);
                        }

                        if (!empty($params['debug_log'])) {
                            logModuleCall('epp', 'TransferSync', ['domain' => $domain, 'step' => 'domainInfo'], $info);
                        }

                        $contacts = [];

                        if (!empty($info['registrant'])) {
                            $contacts[1] = $info['registrant'];
                        }

                        foreach (($info['contact'] ?? []) as $contact) {
                            if (!is_array($contact)) {
                                continue;
                            }

                            $type = $contact['type'] ?? null;
                            $id   = $contact['id'] ?? null;

                            if (!$type || !$id) {
                                continue;
                            }

                            if ($type === 'admin') {
                                $contacts[2] = $id;
                            } elseif ($type === 'tech') {
                                $contacts[3] = $id;
                            } elseif ($type === 'billing') {
                                $contacts[4] = $id;
                            }
                        }

                        $contactIds = [];

                        if (!empty($contacts)) {
                            $contactIds = epp_insertContacts($params, $contacts);
                        }

                        $dates = epp_registryDates($info) + epp_registryDates([
                            'exDate' => $expDate,
                            'trDate' => $domainTransfer['acDate'] ?? null,
                        ]);
                        epp_insertDomain($params, $contactIds, $dates);
                    }
                }
            break;
            case 'clientRejected':
            case 'clientCancelled':
            case 'serverCancelled':
                $return['failed'] = true;
                $return['reason'] = $trStatus;
            break;
            default:
                $return = array(
                    'error' => sprintf('invalid transfer status: %s', $trStatus)
                );
            break;
        }

        if (!empty($params['gtld'])) {
            Capsule::table('namingo_domain')->where('name', $domain)->update(['trstatus' => $trStatus]);
        }

        return $return;
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_Sync(array $params = [])
{
    $return = [];
    try {
        $epp = epp_client($params);
        $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
        $domain = function_exists('idn_to_ascii')
            ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
            : $domain;

        $info = $epp->domainInfo([
            'domainname' => $domain,
        ]);

        if (isset($info['error'])) {
            throw new \Exception($info['error']);
        }

        if (!empty($params['debug_log'])) {
            logModuleCall('epp', 'Sync', ['domain' => $domain, 'step' => 'domainInfo'], $info);
        }

        if (!empty($params['gtld'])) {
            $dates = epp_registryDates($info);
            $expDate = $dates['exdate'] ?? '';
            $timestamp = $expDate !== '' ? strtotime($expDate . ' UTC') : false;
        } else {
            $expDate = (string)($info['exDate'] ?? '');
            $timestamp = !empty($expDate) ? strtotime(substr((string)$expDate, 0, 19)) : false;
        }

        if ($timestamp === false) {
            return array(
                'error' => 'Empty expDate date for domain: ' . $params['domain']
            );
        }

        $expDate = preg_replace("/^(\d+\-\d+\-\d+)\D.*$/", "$1", $expDate);

        if (!empty($params['gtld'])) {
            if (!empty($info['roid'])) {
                $dates['registry_domain_id'] = $info['roid'];
            }
            Capsule::table('namingo_domain')->where('name', $domain)->update($dates);
        }

        $isExpired = $timestamp !== null && $timestamp < time();

        return [
            'expirydate' => $expDate,
            $isExpired ? 'expired' : 'active' => true,
        ];
    } catch (\Throwable $e) {
        return ['error' => $e->getMessage()];
    } finally {
        if ($epp) {
            epp_client_logout($epp);
        }
    }
}

function epp_create_table()
{
    if (!Capsule::schema()->hasTable('epp_domain_status')) {
        try {
            Capsule::schema()->create('epp_domain_status',
            function (Blueprint $table)
            {
                $table->increments('id');
                $table->integer('domain_id');
                $table->enum('status', array(
                    'clientDeleteProhibited',
                    'clientHold',
                    'clientRenewProhibited',
                    'clientTransferProhibited',
                    'clientUpdateProhibited',
                    'inactive',
                    'ok',
                    'pendingCreate',
                    'pendingDelete',
                    'pendingRenew',
                    'pendingTransfer',
                    'pendingUpdate',
                    'serverDeleteProhibited',
                    'serverHold',
                    'serverRenewProhibited',
                    'serverTransferProhibited',
                    'serverUpdateProhibited'
                ))->default('ok');
                $table->unique(array(
                    'domain_id',
                    'status'
                ));
                $table->foreign('domain_id')->references('id')->on('tbldomains')->onDelete('cascade');
            });
        }

        catch (\Throwable $e) {
            echo "Unable to create table 'epp_domain_status': {$e->getMessage() }";
        }
    }
}

function epp_create_column()
{
    if (!Capsule::schema()->hasColumn('tbldomains', 'trstatus')) {
        try {
            Capsule::schema()->table('tbldomains',
            function (Blueprint $table)
            {
                $table->enum('trstatus', array(
                    'clientApproved',
                    'clientCancelled',
                    'clientRejected',
                    'pending',
                    'serverApproved',
                    'serverCancelled'
                ))->nullable()->after('status');
            });
        }

        catch (\Throwable $e) {
            echo "Unable to alter table 'tbldomains' add column 'trstatus': {$e->getMessage() }";
        }
    }
}

function epp_insertContacts($params, $contacts) {
    $contactIds = [];

    foreach ((array)$contacts as $createdId) {
        if (empty($createdId)) {
            continue;
        }

        $contactIds[] = Capsule::table('namingo_contact')->insertGetId([
            'identifier' => $createdId,
            'voice' => $params['fullphonenumber'],
            'email' => $params['email'],
            'name' => trim(($params['firstname'] ?? '') . ' ' . ($params['lastname'] ?? '')),
            'org' => $params['companyname'] ?? '',
            'street1' => $params['address1'] ?? '',
            'street2' => $params['address2'] ?? '',
            'street3' => $params['address3'] ?? '',
            'city' => $params['city'] ?? '',
            'sp' => $params['state'] ?? '',
            'pc' => $params['postcode'] ?? '',
            'cc' => $params['countrycode'] ?? $params['country'] ?? '',
            'clid' => 1,
            'crdate' => date('Y-m-d H:i:s.u'),
        ]);
    }

    return $contactIds;
}

// Only write valid registry timestamps. Missing fields must leave existing values intact.
function epp_registryDates(array $response): array
{
    $utc = new \DateTimeZone('UTC');
    $dates = [];
    $fields = ['crDate' => 'crdate', 'exDate' => 'exdate', 'upDate' => 'lastupdate', 'trDate' => 'trdate'];
    $pattern = '/^[1-9]\d{3}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-](?:0\d|1[0-4]):[0-5]\d)?)?$/D';
    foreach ($fields as $key => $column) {
        $value = $response[$key] ?? null;
        if (!is_string($value) || !preg_match($pattern, $value)) {
            continue;
        }
        try {
            $date = new \DateTimeImmutable($value, $utc);
            if (empty(\DateTimeImmutable::getLastErrors()['warning_count'])) {
                $dates[$column] = $date->setTimezone($utc)->format('Y-m-d H:i:s.v');
            }
        } catch (\Exception $e) {
            // Ignore invalid optional dates returned by the registry.
        }
    }
    return $dates;
}

function epp_insertDomain($params, $contactIds, array $dates = []) {
    $domain = $params['sld'] . '.' . ltrim($params['tld'], '.');
    $domain = function_exists('idn_to_ascii')
        ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain)
        : $domain;

    $domainId = Capsule::table('namingo_domain')->where('name', $domain)->value('id');

    if ($domainId) {
        if ($dates) {
            Capsule::table('namingo_domain')->where('id', $domainId)->update($dates);
        }
        return $domainId;
    }

    // Both dates are mandatory on insert, even if the registry omitted them.
    $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    $dates['crdate'] ??= $now->format('Y-m-d H:i:s.v');
    $dates['exdate'] ??= $now->modify('+' . (int)($params['regperiod'] ?? 1) . ' years')->format('Y-m-d H:i:s.v');
    $domainId = Capsule::table('namingo_domain')->insertGetId($dates + [
        'name' => $domain,
        'registry_domain_id' => '',
        'clid' => 1,
        'crid' => 1,
        'registrant' => $contactIds[0] ?? null,
        'admin' => $contactIds[1] ?? null,
        'tech' => $contactIds[2] ?? null,
        'billing' => $contactIds[3] ?? null,
        'ns1' => $params['ns1'] ?? null,
        'ns2' => $params['ns2'] ?? null,
        'ns3' => $params['ns3'] ?? null,
        'ns4' => $params['ns4'] ?? null,
        'ns5' => $params['ns5'] ?? null
    ]);

    return $domainId;
}

function epp_getNamingoDomainId($whmcsDomainId) {
    $result = Capsule::selectOne("
        SELECT namingo_domain.id
        FROM namingo_domain
        JOIN tbldomains ON namingo_domain.name = tbldomains.domain
        WHERE tbldomains.id = ?
        LIMIT 1
    ", [$whmcsDomainId]);

    return $result ? $result->id : null;
}

function epp_getWhmcsDomainIdFromNamingo($namingoDomainName) {
    $namingoDomainName = strtolower($namingoDomainName);

    return Capsule::table('tbldomains')
        ->where('domain', $namingoDomainName)
        ->value('id');
}

function epp_GetContactDetailsFromDb(array $params = []): array
{
    $domain = ($params['sld'] ?? '') . '.' . ltrim((string)($params['tld'] ?? ''), '.');
    $domain = trim($domain, '.');

    if ($domain === '.' || $domain === '') {
        return [];
    }

    // Find local domain row
    $d = Capsule::table('namingo_domain')
        ->select('registrant')
        ->where('name', $domain)
        ->first();

    // Load registrant contact (or use the WHMCS fallback below).
    $c = Capsule::table('namingo_contact')
        ->where('id', (int)($d->registrant ?? 0))
        ->first();

    if (!$c) {
        // Fallback to the contact selected on the original WHMCS order.
        // contactid = 0 means use the default tblclients contact.
        $whmcs = Capsule::table('tbldomains as td')
            ->leftJoin('tblorders as o', 'o.id', '=', 'td.orderid')
            ->leftJoin('tblcontacts as tct', function ($join) {
                $join->on('tct.id', '=', 'o.contactid')
                    ->on('tct.userid', '=', 'td.userid');
            })
            ->join('tblclients as tc', 'tc.id', '=', 'td.userid')
            ->where('td.domain', $domain)
            ->orderByDesc('td.id')
            ->selectRaw("
                CONCAT(
                    TRIM(CASE WHEN tct.id IS NOT NULL THEN tct.firstname ELSE tc.firstname END),
                    ' ',
                    TRIM(CASE WHEN tct.id IS NOT NULL THEN tct.lastname ELSE tc.lastname END)
                ) AS name
            ")
            ->addSelect([
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.companyname ELSE tc.companyname END AS org'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.address1 ELSE tc.address1 END AS street1'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.address2 ELSE tc.address2 END AS street2'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.city ELSE tc.city END AS city'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.state ELSE tc.state END AS sp'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.postcode ELSE tc.postcode END AS pc'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.country ELSE tc.country END AS cc'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.phonenumber ELSE tc.phonenumber END AS voice'),
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.email ELSE tc.email END AS email'),
            ])
            ->first();

        if (!$whmcs) {
            return [];
        }

        $c = $whmcs;
    }

    return [
        'Registrant' => [
            'Name'              => $c->name ?? '',
            'Organization'      => $c->org ?? '',
            'Street 1'          => $c->street1 ?? '',
            'Street 2'          => $c->street2 ?? '',
            'Street 3'          => $c->street3 ?? '',
            'City'              => $c->city ?? '',
            'State or Province' => $c->sp ?? '',
            'Postal Code'       => $c->pc ?? '',
            'Country Code'      => $c->cc ?? '',
            'Phone'             => $c->voice ?? '',
            'Fax'               => $c->fax ?? '',
            'Email'             => $c->email ?? '',
        ],
    ];
}

function epp_SaveRegistrantContactToDb(array $params = []): array
{
    $domain = ($params['sld'] ?? '') . '.' . ltrim((string)($params['tld'] ?? ''), '.');
    $domain = trim($domain, '.');

    $a = $params['contactdetails']['Registrant'] ?? [];
    if (empty($a)) {
        return ['success' => true];
    }

    $name = $a['Name'] ?? ($a['Full Name'] ?? '');
    [$firstName, $lastName] = array_pad(preg_split('/\s+/', trim($name), 2), 2, '');
    $fullName = trim($firstName . ' ' . $lastName);

    $org     = $a['Organization'] ?? ($a['Organisation Name'] ?? '');
    $street1 = $a['Street 1'] ?? ($a['Address 1'] ?? '');
    $street2 = $a['Street 2'] ?? ($a['Address 2'] ?? '');
    $street3 = $a['Street 3'] ?? ($a['Address 3'] ?? '');
    $city    = $a['City'] ?? '';
    $sp      = $a['State or Province'] ?? ($a['State'] ?? '');
    $pc      = $a['Postal Code'] ?? ($a['Postcode'] ?? '');
    $cc      = $a['Country Code'] ?? ($a['Country'] ?? '');
    $phone   = $a['Phone'] ?? '';
    $email   = $a['Email'] ?? '';

    // Find local domain row
    $d = Capsule::table('namingo_domain')
        ->select('registrant')
        ->where('name', $domain)
        ->first();

    // Create missing local domain from existing WHMCS dates.
    if (!$d) {
        $whmcs = Capsule::table('tbldomains')->where('domain', $domain)
            ->first(['registrationdate', 'expirydate']);
        if (!$whmcs || empty($whmcs->expirydate) || substr($whmcs->expirydate, 0, 10) === '0000-00-00') {
            return ['error' => 'Missing WHMCS domain or valid expiry date'];
        }
        Capsule::table('namingo_domain')->insert([
            'name' => $domain, 'registry_domain_id' => '', 'clid' => 1, 'crid' => 1,
            'crdate' => (!empty($whmcs->registrationdate) && $whmcs->registrationdate !== '0000-00-00')
                ? $whmcs->registrationdate . ' 00:00:00' : date('Y-m-d H:i:s.u'),
            'exdate' => $whmcs->expirydate . ' 00:00:00',
        ]);
    }

    // Create and attach a registrant if the reference is NULL or stale.
    if (empty($d->registrant)
        || !Capsule::table('namingo_contact')->where('id', (int)$d->registrant)->exists()
        || Capsule::table('namingo_domain')->where('registrant', (int)$d->registrant)->where('name', '!=', $domain)->exists()) {
        $id = Capsule::table('namingo_contact')->insertGetId([
            'identifier' => 'LOCAL-' . strtoupper(epp_random_contact_id()),
            'name' => $fullName, 'email' => $email, 'city' => $city, 'cc' => $cc,
            'clid' => 1, 'crdate' => date('Y-m-d H:i:s.u'),
        ]);
        Capsule::table('namingo_domain')->where('name', $domain)->update(['registrant' => $id]);
        $d = (object)['registrant' => $id];
    }

    Capsule::table('namingo_contact')
        ->where('id', (int)$d->registrant)
        ->update([
            'voice'      => $phone,
            'email'      => $email,
            'name'       => $fullName,
            'org'        => $org,
            'street1'    => $street1,
            'street2'    => $street2,
            'street3'    => $street3,
            'city'       => $city,
            'sp'         => $sp,
            'pc'         => $pc,
            'cc'         => $cc,
            'upid'       => 1,
            'lastupdate' => date('Y-m-d H:i:s.u'),
        ]);

    return ['success' => true];
}

function epp_random_contact_id(int $len = 10): string {
    $alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
    $out = '';
    for ($i = 0; $i < $len; $i++) {
        $out .= $alphabet[random_int(0, strlen($alphabet) - 1)];
    }
    return strtoupper($out);
}

function epp_random_auth_pw(int $len = 16): string {
    $result = '';
    $uppercaseChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    $lowercaseChars = "abcdefghijklmnopqrstuvwxyz";
    $numbers = "1234567890";
    $specialSymbols = "!=+-";
    $minLength = 16;
    $maxLength = 16;
    $length = mt_rand($minLength, $maxLength);

    // Include at least one character from each set
    $result .= $uppercaseChars[mt_rand(0, strlen($uppercaseChars) - 1)];
    $result .= $lowercaseChars[mt_rand(0, strlen($lowercaseChars) - 1)];
    $result .= $numbers[mt_rand(0, strlen($numbers) - 1)];
    $result .= $specialSymbols[mt_rand(0, strlen($specialSymbols) - 1)];

    // Append random characters to reach the desired length
    while (strlen($result) < $length) {
        $chars = $uppercaseChars . $lowercaseChars . $numbers . $specialSymbols;
        $result .= $chars[mt_rand(0, strlen($chars) - 1)];
    }

    return $result;
}

function epp_getPtValidation(array $contact, array $params, string $role): array
{
    $moduleActive = Capsule::table('tbladdonmodules')
        ->whereIn('module', [
            'namingo_registrar',
            'namingo_contact_validation',
        ])
        ->exists();

    if (!$moduleActive) {
        throw new \RuntimeException(
            'PT contact operations require namingo_registrar or '
            . 'namingo_contact_validation to be active.'
        );
    }

    $email = trim((string) ($contact['email'] ?? ''));
    $ownerId = (int) ($params['userid'] ?? 0);
    $domainId = (int) ($params['domainid'] ?? 0);
    $contactId = null;

    // A known domain/order determines the registrant identity. Never fall
    // back to a different customer or to a different selected order contact.
    if ($domainId > 0) {
        $identity = Capsule::table('tbldomains as td')
            ->join('tblclients as tc', 'tc.id', '=', 'td.userid')
            ->leftJoin('tblorders as o', 'o.id', '=', 'td.orderid')
            ->leftJoin('tblcontacts as tct', function ($join) {
                $join->on('tct.id', '=', 'o.contactid')
                    ->on('tct.userid', '=', 'td.userid');
            })
            ->where('td.id', $domainId)
            ->select([
                'td.userid as client_id',
                'o.contactid as order_contact_id',
                'o.userid as order_owner_id',
                'tct.id as resolved_contact_id',
                Capsule::raw('CASE WHEN tct.id IS NOT NULL THEN tct.email ELSE tc.email END AS email'),
            ])
            ->first();

        if (!$identity || ($ownerId > 0 && $ownerId !== (int) $identity->client_id)
            || ($identity->order_owner_id !== null && (int) $identity->order_owner_id !== (int) $identity->client_id)
            || ((int) $identity->order_contact_id > 0 && !(int) $identity->resolved_contact_id)) {
            throw new \RuntimeException('Cannot resolve the PT domain/order contact identity.');
        }
        $ownerId = (int) $identity->client_id;

        if (strcasecmp(trim((string) $identity->email), $email) === 0) {
            $contactId = (int) $identity->resolved_contact_id;
        } elseif ($role === 'registrant') {
            throw new \RuntimeException('PT registrant email does not match the selected order contact.');
        }
    }

    if ($ownerId <= 0) {
        throw new \RuntimeException('Cannot identify the WHMCS owner for the PT contact.');
    }

    // Without an exact order identity (or for other contact roles), accept
    // only a unique matching account/contact within this owner.
    if ($contactId === null) {
        $matches = [];
        $clientEmail = Capsule::table('tblclients')->where('id', $ownerId)->value('email');
        if ($clientEmail !== null && strcasecmp(trim((string) $clientEmail), $email) === 0) {
            $matches[] = 0;
        }
        foreach (Capsule::table('tblcontacts')->where('userid', $ownerId)
            ->where('email', $email)->limit(2)->get(['id']) as $row) {
            $matches[] = (int) $row->id;
        }
        if (count($matches) !== 1) {
            throw new \RuntimeException('Cannot identify a unique WHMCS contact for the PT email.');
        }
        $contactId = $matches[0];
    }

    $validation = Capsule::table('namingo_contact_validation')
        ->where('client_id', $ownerId)
        ->where('contact_id', $contactId)
        ->orderByDesc('validation_checked_at')
        ->first();

    return epp_ptAttestation($contact, (array) $validation);
}

function epp_ptAttestation(array $contact, array $validation): array
{
    // The date is part of the manual approval, not validation_checked_at:
    // generic email workflows can refresh the latter independently.
    $fields = ['type', 'firstname', 'lastname', 'companyname', 'address1', 'address2',
        'address3', 'city', 'state', 'postcode', 'country', 'fullphonenumber', 'email', 'vat'];
    $data = [];
    foreach ($fields as $field) {
        $data[$field] = (string) ($contact[$field] ?? '');
    }
    // Use the full name as transmitted by the EPP contact command.
    $data['firstname'] .= ' ' . $data['lastname'];
    unset($data['lastname']);
    $hash = hash('sha256', json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE));
    $method = (string) ($validation['validation_method'] ?? '');
    $pattern = '/\Apt_full_verified:(\d{4}-\d{2}-\d{2}):([a-f0-9]{64})\z/';
    $methods = [$method];

    // The WHMCS validation addon stores one row per account/contact, but
    // appends an audit entry for each manual approval. Distinct role payloads
    // sharing that identity must not overwrite one another's attestations.
    // Only consult history when the current method is a PT approval, and
    // never cross a revocation, token reset or ordinary validation.
    if (preg_match($pattern, $method)) {
        $currentLogged = false;
        foreach (array_reverse(preg_split('/\R/', (string) ($validation['validation_log'] ?? ''))) as $line) {
            // Notes can contain arbitrary text; only interpret the action and method.
            $entry = explode(' | Note: ', $line, 2)[0];
            if (str_starts_with($entry, 'Validated by email token on ')) {
                break;
            }
            if (!preg_match('/\A\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] (Validated manually|Marked as unvalidated|Generated validation token) by .+? using method: (.+)\z/', $entry, $logged)) {
                continue;
            }
            if ($logged[1] !== 'Validated manually' || !preg_match($pattern, $logged[2])) {
                break;
            }
            // Do not recover older approvals unless the current method is
            // backed by the most recent manual validation event.
            if (!$currentLogged && $logged[2] !== $method) {
                break;
            }
            $currentLogged = true;
            $methods[] = $logged[2];
        }
    }

    $date = null;
    foreach ($methods as $candidate) {
        if (!preg_match($pattern, $candidate, $match) || !hash_equals($hash, $match[2])) {
            continue;
        }
        $parsed = \DateTimeImmutable::createFromFormat('!Y-m-d', $match[1], new \DateTimeZone('UTC'));
        if ($parsed !== false && $parsed->format('Y-m-d') === $match[1]) {
            $date = $parsed;
        }
        // The latest explicit approval for this exact payload is authoritative.
        break;
    }

    $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    if ((int) ($validation['is_validated'] ?? 0) !== 1
        || !filter_var($data['email'], FILTER_VALIDATE_EMAIL)
        || trim($data['fullphonenumber']) === ''
        || $date === null || $date > $now || $date->modify('+3 years') <= $now) {
        throw new \RuntimeException(
            'PT contact requires current full manual verification. After checking identity, '
            . 'contact data, email and telephone, record method pt_full_verified:YYYY-MM-DD:' . $hash
            . ' (actual UTC verification date).'
        );
    }

    return [
        'validated' => 'true',
        'validatedDate' => $date->format('Y-m-d\TH:i:s\Z'),
    ];
}

function epp_client(array $params)
{
    $profile = $params['registry_profile'] ?? 'generic';

    $epp = EppRegistryFactory::create($profile);

    if (!empty($params['debug_log'])) {
        if (
            !class_exists(\Monolog\Logger::class)
            || !class_exists(\Monolog\Handler\RotatingFileHandler::class)
            || !class_exists(\Monolog\Formatter\LineFormatter::class)
        ) {
            throw new \RuntimeException('EPP debug logging requires monolog/monolog.');
        }

        $logPath = trim((string) ($params['debug_log_path'] ?? ''));
        $epp->setLogPath($logPath !== '' ? $logPath : __DIR__ . '/../log');
    } else {
        $epp->disableLogging();
    }

    $tls_version = '1.2';
    if (!empty($params['tls_version'])) {
        $tls_version = '1.3';
    }
    
    $verify_peer = false;
    if ($params['verify_peer'] == 'on') {
        $verify_peer = true;
    }

    $moduleDir = __DIR__;

    $certPath = trim($params['local_cert'] ?? '');
    $keyPath  = trim($params['local_pk'] ?? '');

    if ($certPath === '' || $keyPath === '') {
        throw new \RuntimeException('Client certificate and private key are required.');
    }

    if ($certPath[0] !== '/' && !preg_match('~^[A-Za-z]:[\\\\/]~', $certPath)) {
        $certPath = $moduleDir . '/' . $certPath;
    }
    if ($keyPath[0] !== '/' && !preg_match('~^[A-Za-z]:[\\\\/]~', $keyPath)) {
        $keyPath = $moduleDir . '/' . $keyPath;
    }

    $certPath = realpath($certPath);
    $keyPath  = realpath($keyPath);

    if ($certPath === false || $keyPath === false) {
        throw new \RuntimeException(
            'EPP TLS certificate or key not found or not readable. '
            . 'cert=' . ($certPath ?: 'false') . ' key=' . ($keyPath ?: 'false')
        );
    }

    // Build connection info from WHMCS module settings
    $info = [
        'host'    => $params['host'] ?? '',
        'port'    => (int)($params['port'] ?? 700),
        'timeout' => 30,
        'tls'     => $tls_version ?? '1.2',
        'bind'    => false,
        'bindip'  => '1.2.3.4:0',
        'verify_peer'      => !empty($verify_peer),
        'verify_peer_name' => false,
        'cafile'           => $params['cafile'] ?? '',
        'local_cert' => $certPath,
        'local_pk' => $keyPath,
        'passphrase'       => $params['passphrase'] ?? '',
        'allow_self_signed'=> true,
    ];
    if ($profile === 'generic') {
        $rawObjects = $params['login_objects'] ?? '';

        $info['loginObjects'] = trim($rawObjects) !== ''
            ? array_values(array_filter(array_map('trim', preg_split('/[,\s]+/', $rawObjects))))
            : [
                'urn:ietf:params:xml:ns:domain-1.0',
                'urn:ietf:params:xml:ns:contact-1.0',
                'urn:ietf:params:xml:ns:host-1.0',
            ];

        $epp->setLoginObjects($info['loginObjects']);

        $rawExtensions = $params['login_extensions'] ?? '';

        $info['loginExtensions'] = trim($rawExtensions) !== ''
            ? array_values(array_filter(array_map('trim', preg_split('/[,\s]+/', $rawExtensions))))
            : [
                'urn:ietf:params:xml:ns:secDNS-1.1',
                'urn:ietf:params:xml:ns:rgp-1.0',
            ];

        $epp->setLoginExtensions($info['loginExtensions']);
    }

    if (empty($info['host']) || empty($info['port'])) {
        throw new \RuntimeException('EPP host/port not configured');
    }

    $epp->connect($info);

    $login = $epp->login([
        'clID'   => $params['clid'] ?? '',
        'pw'     => $params['pw'] ?? '',
        'prefix' => $params['registrarprefix'] ?? 'epp',
    ]);

    if (isset($login['error'])) {
        throw new \RuntimeException('Login Error: ' . $login['error']);
    }

    return $epp;
}

function epp_client_logout($epp)
{
    try { $epp->logout(); } catch (\Throwable $e) {}
}
