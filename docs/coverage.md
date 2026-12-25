# Coverage of automated threats

The OWASP [Automated Threats to Web Applications](https://owasp.org/www-project-automated-threats-to-web-applications/)
project names 21 ways bots abuse a web application. This page uses its list as a checklist for Oluso.

A threat counts as covered when a [starter policy](templates.md) stops it as shipped, and partly covered when Oluso
stops part of it. Each covered or partly covered row names the test in `tests/test_automated_threats.py` that runs
the attack through that template in enforce mode. The same file runs an ordinary customer through every template,
and none of their requests may be stopped.

| ID | Threat | Coverage | How | Tests |
|---|---|---|---|---|
| OAT-001 | Carding | Covered | Checkout counts declined cards per session and per address, different cards declined per session and per address, and declines across the whole checkout. | `test_oat_001_carding`, `test_oat_001_carding_spread_over_sessions_and_addresses` |
| OAT-002 | Token cracking | Covered | Code redemption counts codes that don't exist per address and per session, and one client setup trying codes from many addresses. | `test_oat_002_token_cracking`, `test_oat_002_token_cracking_over_proxies` |
| OAT-003 | Ad fraud | Not covered | Fake clicks on ads happen on the ad network's servers, out of Oluso's sight. A click-tracking route of your own can take a per-client limit like any other route. | |
| OAT-004 | Fingerprinting | Partly | Oluso catches the probing that finds out what software you run: scanner paths, sprays of missing pages, and decoys. It doesn't remove the headers that name your software. | `test_oat_004_fingerprinting_probes_are_caught` |
| OAT-005 | Scalping | Partly | Holds that never become purchases are counted per session and per address. A farm of real browsers with real cards looks like many customers. | `test_oat_005_scalping_held_stock` |
| OAT-006 | Expediting | Not covered | The slow steps differ by business, so no template limits them. A per-session limit on the step is the place to start. | |
| OAT-007 | Credential cracking | Covered | Sign-in counts failures per address, per account, and per account across addresses, and stops tries that come faster than a person types. | `test_oat_007_credential_cracking`, `test_oat_007_a_script_that_signs_in_every_second_is_stopped_at_the_fifth_try`, `test_oat_007_a_script_without_cookies_is_stopped_at_the_sixth_try` |
| OAT-008 | Credential stuffing | Covered | Sign-in counts the different accounts one address fails on, and one client setup failing from many addresses. | `test_oat_008_credential_stuffing_from_one_address`, `test_oat_008_credential_stuffing_over_proxies` |
| OAT-009 | CAPTCHA defeat | Not covered | Oluso's own challenge is a proof of work, which a solver passes. A [challenge provider](how-it-works.md#challenge-providers) can take its place, but Oluso doesn't detect solving services. So a pass only ever lifts a challenge that could be a person's bad luck, never a block, a hold, or a limit that isn't marked passable. | |
| OAT-010 | Card cracking | Covered | One card declined again and again, from any address, is blocked for a day. | `test_oat_010_card_cracking` |
| OAT-011 | Scraping | Covered | Pages read per address and per session count by path, so named pages count as well as numbered records. | `test_oat_011_scraping`, `test_oat_011_scraping_records_by_number` |
| OAT-012 | Cashing out | Covered | [Money rules](money.md) flag payouts that follow deposits within a day, accounts that many wallets pay out to, deposits into long-quiet wallets, and payouts the balance never covered. Payouts and new payout accounts need a trusted account. | `test_oat_012_cashing_out`, `test_oat_012_cashing_out_through_a_shared_account`, `test_oat_012_cashing_out_needs_a_trusted_account` |
| OAT-013 | Sniping | Not covered | A last-second bid is one ordinary request. Telling it apart takes the auction's own rules. | |
| OAT-014 | Vulnerability scanning | Covered | Scanner paths, attack tool user agents, injection in parameters, headers, and bodies, and a block for a sender that keeps trying variants. | `test_oat_014_vulnerability_scanning` |
| OAT-015 | Denial of service | Partly | Per-address rates and surge limits slow a flood of requests from a few senders. A flood large enough to fill your network needs your host's or a CDN's protection in front of Oluso. | `test_oat_015_denial_of_service_slows_one_sender` |
| OAT-016 | Skewing | Not covered | No template ships a limit on votes, likes, or view counts. A per-session and per-client limit on that route is the place to start. | |
| OAT-017 | Spamming | Covered | Comments, listings, and messages are limited per session and per address, messages per number of different recipients, and reviews per number of different items. | `test_oat_017_spamming_comments`, `test_oat_017_spamming_messages`, `test_oat_017_spamming_reviews` |
| OAT-018 | Footprinting | Partly | Decoy paths, sprays of missing pages, and scanner paths. Oluso doesn't hide which pages exist. | `test_oat_018_footprinting_a_decoy` |
| OAT-019 | Account creation | Covered | Sign-ups per address, sign-ups far above the usual rate, sign-ups whose email is never verified, and the fields that would make a new account an admin. | `test_oat_019_account_creation`, `test_oat_019_accounts_never_verified` |
| OAT-020 | Account aggregation | Partly | One session used by two programs, and one API key used from many networks. An aggregator that signs in with each user's own password looks like that user. | `test_oat_020_account_aggregation_a_session_in_two_programs` |
| OAT-021 | Denial of inventory | Covered | Seats, slots, and stock held and never bought are counted per session and per address. A hold that becomes a booking takes itself off the count. | `test_oat_021_denial_of_inventory`, `test_oat_021_holds_that_get_booked_are_fine` |

That is 11 covered, 5 partly covered, and 5 not covered.

## Beyond the list

These are tested too, in the same file:

| Abuse | How | Test |
|---|---|---|
| SMS pumping | A list of the places you serve refuses texts to anywhere else. Texts to a number range whose codes are almost never entered get a challenge that a person passes, so pumping can't shut the range for everyone. | `test_sms_pumping_to_one_number_range`, `test_pumping_cant_shut_a_number_range_for_everyone`, `test_texts_only_to_the_destinations_a_business_serves` |
| One phone flooded with codes | Codes per number. | `test_one_phone_flooded_with_codes` |
| A leaked API key | One key used from many networks. | `test_an_api_key_used_from_many_networks` |
| Double-spend races | The same transfer several times within two seconds. | `test_a_double_spend_race` |

The OWASP threat names and identifiers are from the OWASP Automated Threats to Web Applications project, licensed
under CC BY-SA 3.0.
