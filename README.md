[![pylint](https://github.com/zerwes/opnsense-fail2ban/actions/workflows/pylint.yml/badge.svg)](https://github.com/zerwes/opnsense-fail2ban/actions/workflows/pylint.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL%20v3-blue.svg)](http://www.gnu.org/licenses/gpl-3.0)

# opnsense-fail2ban
fail2ban action script for opnsense

## features

 * uses the [opnsense api](https://docs.opnsense.org/development/api.html)
 * ban action i.e. add a new IP to the alias
 * unban action i.e. remove a IP from the alias
 * flush action i.e. clear all IPs from the alias
 * list action i.e. display the IPs from the alias
 * optional: check if the IP is listed or removed from the alias
 * optional: kill all states for the IP in questio after adding it to the alias
 * use a predefined alias by default or define it via a argument

## usage

```
usage: opnsense-fail2ban.py [-h] [-l {CRITICAL,FATAL,ERROR,WARN,WARNING,INFO,DEBUG,NOTSET}] [-g GROUP] [-a {ban,unban,clear,list}] [-i IP] [-c] [-k]

manipulate a opnsense alias by adding/removing IPs

options:
  -h, --help            show this help message and exit
  -l, --loglevel {CRITICAL,FATAL,ERROR,WARN,WARNING,INFO,DEBUG,NOTSET}
                        set loglevel
  -g, --group GROUP     group/alias for actions (default: Fail2ban)
  -a, --action {ban,unban,clear,list}
                        action to perform (default: list)
  -i, --ip IP           IP to ban/unban
  -c, --check           re-fetch and check alias after ban/unban
  -k, --kill            kill states after ban action for a IP
```

## requirements

All requirements are defined in [requirements.txt](requirements.txt).

You can install them using:
```
pip install -r requirements.txt
```

On debian and derivates you can use:
```
apt install python3-simplejson python3-requests
```
if you prefer to use the package manager instead of pip.

## setup

1. In OPNSense create an alias with [Type: Hosts(s)](https://docs.opnsense.org/manual/aliases.html#alias-types).
2. Create a new user with scrambled password and the following privileges:
    * Diagnostics: PF Table IP addresses
    * Diagnostics: Show States
    * Firewall: Alias: Edit
3. Download its API key and secret and edit the following within `opnsense-fail2ban.conf`:
    * `opnsense_api_host`
    * `opnsense_api_key`
    * `opnsense_api_secret`
    * `opnsense_default_alias`
4. Define the following action in `/etc/fail2ban/action.d/opnsense-fail2ban.conf` for fail2ban:
    ```ini
    [Definition]
    actionstart = /usr/local/sbin/opnsense-fail2ban.py --action clear
    actionstop = /usr/local/sbin/opnsense-fail2ban.py --action clear
    actioncheck = /bin/true
    actionban = /usr/local/sbin/opnsense-fail2ban.py --kill --action ban --ip <ip>
    actionunban = /usr/local/sbin/opnsense-fail2ban.py --action unban --ip <ip>

    [Init]
    name = opnsense-fail2ban
    timeout = 120
    ```

    For the ban action, the `--kill` argument kills all states for the IP which is required to block its already established connections.
5. Make this action default within `jail.local` either globally or within a specific jail:
    ```ini
   banaction = opnsense-fail2ban
   banaction_allports = opnsense-fail2ban
   ```

## caveats

### ssl
See the documentation for `opnsense_ca_cert` key within [opnsense-fail2ban.conf.sample](./opnsense-fail2ban.conf.sample).

### diverged alias and fail2ban state
Sometimes it might happen that the state of the alias and the fail2ban database might diverge (this can happen by manual editing the alias etc...).

There is a small script snippet to keep f2b banns and the opnsense alias in sync as a gist:
https://gist.github.com/zerwes/f9f659a0751ee3acb6ba8910a9185f3d

## links
### opnsense api
 * https://docs.opnsense.org/development/how-tos/api.html
 * https://docs.opnsense.org/development/api.html

### opnsense certificates
 * https://docs.opnsense.org/manual/certificates.html
 * https://docs.opnsense.org/manual/how-tos/self-signed-chain.html

### blog post on the topic
 * https://zero-sys.net/ubloit/blog/opnsensefail2ban
