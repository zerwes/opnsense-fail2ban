#! /usr/bin/env python3
# vim: set fileencoding=utf-8
# vim: tabstop=4 expandtab shiftwidth=4 softtabstop=4 smartindent

# manipulate a opnsense alias by adding/removing IPs
#
# ban:
#   opnsense-fail2ban.py -l DEBUG -a ban -i 11.22.33.44 -c
#
# unban:
#   opnsense-fail2ban.py -l DEBUG -a unban -i 11.22.33.44 -c


# helpful hints found in the src code from opnsense-core
# https://docs.opnsense.org/development/api/core/firewall.html
# src/opnsense/mvc/app/views/OPNsense/Firewall/alias_util.volt
# src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/AliasUtilController.php
# src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/AliasController.php
# https://docs.opnsense.org/development/api/core/diagnostics.html
# src/opnsense/mvc/app/controllers/OPNsense/Diagnostics/Api/FirewallController.php

# pylint: disable=invalid-name,missing-module-docstring,redefined-outer-name

import argparse
import configparser
import json
import logging
import os
import pprint
import sys

import requests
import urllib3


def _cert_convert(value):
    if value.lower() in ('true', '1', 'yes', 'on'):
        return True
    if value.lower() in ('false', '0', 'no', 'off'):
        return False
    return value  # leave all other values as strings


config = configparser.ConfigParser(converters={'cert': _cert_convert})
config.read(os.path.dirname(__file__) + '/opnsense-fail2ban.conf')

# define endpoint and credentials
api_key = config['DEFAULT']['opnsense_api_key']
api_secret = config['DEFAULT']['opnsense_api_secret']
ca_cert = config.getcert('DEFAULT', 'opnsense_ca_cert')
disable_urllib_warnings = config.getboolean('DEFAULT', 'disable_urllib_warnings')

if disable_urllib_warnings:
    urllib3.disable_warnings()

# /api/<module>/<controller>/<command>/[<param1>/[<param2>/...]]
api_url = 'https://%s/api' % config['DEFAULT']['opnsense_api_host']

# default alias to use
default_alias = config['DEFAULT']['opnsense_default_alias']


class LoggingAction(argparse.Action):  # pylint: disable=missing-class-docstring
    def __call__(self, parser, namespace, values, option_string=None):
        # print '%r %r %r' % (namespace, values, option_string)
        logger = logging.getLogger()
        logger.setLevel(values)
        setattr(namespace, self.dest, values)


def _send_request(url, method="post", headers=None, json_param=None):
    response = getattr(requests, method)(
        url,
        headers=headers,
        json=json_param,
        auth=(api_key, api_secret),
        verify=ca_cert,
    )

    if response.status_code == 200:
        logger.debug('Request sent successfully. Response code: %d', response.status_code)
        return json.loads(response.text)
    else:
        if logger.isEnabledFor(logging.DEBUG):
            pprint.PrettyPrinter(indent=4).pprint(response)
        sys.exit('ERROR @ %s: %s :: %s' % (url, response.status_code, response.text))


def list_alias():
    """fetch alias via utils API and return a list of IPs"""
    # ACL: Diagnostics: PF Table IP addresses
    url = '%s/%s/%s' % (api_url, 'firewall/alias_util/list', args.group,)
    cont = _send_request(url, method="get")
    return [ad['ip'] for ad in cont['rows']]


def alias_util_post(aliasaction, ip):
    """alias_util action"""
    # ACL: Diagnostics: PF Table IP addresses
    purl = '%s/%s/%s/%s' % (api_url, 'firewall/alias_util', aliasaction, args.group)
    headers = {'Content-Type': 'application/json'}
    json_param = {'address': '%s' % ip}
    _send_request(purl, headers=headers, json_param=json_param)


def get_states(ip):
    """query states for a defined IP"""
    # ACL: Diagnostics: Show States
    purl = '%s/%s/queryStates' % (api_url, 'diagnostics/firewall')
    headers = {'Content-Type': 'application/json'}
    json_param = {'searchPhrase': '%s' % ip}
    return _send_request(purl, headers=headers, json_param=json_param)


def kill_states(ip):
    """kill all states for a defined IP"""
    # ACL: Diagnostics: Show States
    purl = '%s/%s/killStates' % (api_url, 'diagnostics/firewall')
    headers = {'Content-Type': 'application/json'}
    json_param = {'filter': '%s' % ip}
    return _send_request(purl, headers=headers, json_param=json_param)


def alias_reconfigure():
    """apply modifications to the alias list"""
    # ACL: Firewall: Alias: Edit
    purl = '%s/%s/reconfigure' % (api_url, 'firewall/alias')
    return _send_request(purl)


logger = logging.getLogger()
logging.basicConfig(
    level=logging.WARN,
    format='%(levelname)s\t[%(name)s] %(funcName)s: %(message)s'
)

parser = argparse.ArgumentParser(description='manipulate a opnsense alias by adding/removing IPs')
# pylint: disable=protected-access
parser.add_argument(
    '-l', '--loglevel',
    help='set loglevel',
    type=str,
    choices=[k for k in logging._nameToLevel if isinstance(k, str)],
    action=LoggingAction
)
parser.add_argument(
    '-g', '--group', type=str,
    default=default_alias,
    help='group/alias for actions (default: %s)' % default_alias
)
parser.add_argument(
    '-a', '--action', type=str,
    choices=['ban', 'unban', 'clear', 'list'],
    default='list',
    help='action to perform (default: list)'
)
parser.add_argument(
    '-i', '--ip', type=str,
    help='IP to ban/unban'
)
parser.add_argument(
    '-c', '--check',
    action='store_true', default=False,
    help='re-fetch and check alias after ban/unban'
)
parser.add_argument(
    '-k', '--kill',
    action='store_true', default=False,
    help='kill states after ban action for a IP'
)

args = parser.parse_args()

if args.loglevel is None:
    logging.disable(logging.CRITICAL)

# get current members
aliascont = list_alias()
if logger.isEnabledFor(logging.DEBUG):
    pprint.PrettyPrinter(indent=4).pprint(aliascont)

if args.action == 'list':
    if aliascont:
        print('alias/group "%s" has the members: %s' % (args.group, ';'.join(aliascont)))
    else:
        print('alias/group "%s" has no members' % args.group)
    sys.exit()

if args.action == 'ban':
    if not args.ip:
        sys.exit('ERROR: missing IP')
    if args.ip in aliascont:
        logger.warning(
            'no need to ban IP %s as it already in the list %s', args.ip, ';'.join(aliascont)
        )
        sys.exit()

    alias_util_post('add', args.ip)

    if args.check:
        aliascont = list_alias()
        logger.debug('current cont: "%s"', '; '.join(aliascont))
        if args.ip in aliascont:
            logger.info('OK: new IP found in cont')
        else:
            sys.exit('ERROR: missing new IP in cont')

    if args.kill:
        logger.info('kill states ...')
        rkill = kill_states(args.ip)
        if logger.isEnabledFor(logging.DEBUG):
            pprint.PrettyPrinter(indent=4).pprint(rkill)

    alias_reconfigure()

if args.action == 'unban':
    if not args.ip:
        sys.exit('ERROR: missing IP')
    if args.ip not in aliascont:
        logger.warning(
            'no need to unban IP %s as it is not in the list %s', args.ip, ';'.join(aliascont)
        )
        sys.exit()

    alias_util_post('delete', args.ip)

    if args.check:
        aliascont = list_alias()
        logger.debug('current cont: "%s"', '; '.join(aliascont))
        if args.ip in aliascont:
            sys.exit('ERROR: IP still found in cont')
        else:
            logger.info('OK: missing new IP in cont')

    alias_reconfigure()

if args.action == 'clear':
    if not aliascont:
        logger.warning('no need to clear %s as it is empty', args.group)
        sys.exit()
    # upstream issue https://github.com/opnsense/core/issues/4196
    # clear seems not to be persistent
    logger.info('delete: %s', ','.join(aliascont))
    for ip in aliascont:
        logger.info('delete %s ...', ip)
        alias_util_post('delete', ip)

    if args.check:
        aliascont = list_alias()
        logger.debug('current cont: "%s"', '; '.join(aliascont))
        if aliascont:
            sys.exit('ERROR: list is not cleared')
        else:
            logger.info('OK: list is empty')

    alias_reconfigure()
