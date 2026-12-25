"""General bot commands: /initadmin, /bounce, /slap, /me, /away, /back,
/search, /help, /donate, /invite, /newgroup, /relays, /url, /welcome.

Calls into moderation.py for the autokick overview/inactivity report used
by /bounce, and into web.routes for cache invalidation used by /url."""
import hmac
import os
import re
import tempfile
import time
from datetime import datetime

import qrcode
from deltachat2 import events, MsgData

import config
import database
import dc_fingerprint
import dc_helpers
import moderation
import relay_notes
import state
import verdict
import web.routes

@config.dc_cli.on(events.NewMessage(command="/initadmin"))
def initadmin_command(bot, accid, event):
    msg = event.msg
    admin_email = database.get_config("admin_dc_email")
    admin_fp = database.get_admin_fingerprint()

    if admin_email or admin_fp:
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Admin is already set. Use `set_admin.py` on the server to change.")
        return

    # Optional: with INITADMIN_TOKEN set, whoever claims the bot has to know it
    token = os.environ.get("INITADMIN_TOKEN", "").strip()
    given = (event.payload or "").strip() if token else ""
    if token and not hmac.compare_digest(given.encode(), token.encode()):
        dc_helpers._send(bot, accid, msg.chat_id,
                         "❌ This bot asks for a code: send /initadmin <code> (INITADMIN_TOKEN on the server).")
        return

    private_chat_message = "❌ The bot needs an end-to-end encrypted private chat first. Send /initadmin there."
    try:
        chat = bot.rpc.get_basic_chat_info(accid, msg.chat_id)
        chat_type = chat.get("chat_type") if isinstance(chat, dict) else getattr(chat, "chat_type", None)
        if str(chat_type) != "Single":
            dc_helpers._send(bot, accid, msg.chat_id, private_chat_message)
            return
        contact = bot.rpc.get_contact(accid, msg.from_id)
        email = contact.address
        fp = dc_fingerprint.get_contact_fingerprint(bot.rpc, accid, msg.from_id)
    except Exception as e:
        config.logger.warning(f"Could not read admin registration identity: {e}")
        dc_helpers._send(bot, accid, msg.chat_id, private_chat_message)
        return

    if not email or not fp:
        dc_helpers._send(bot, accid, msg.chat_id, private_chat_message)
        return

    if not database.claim_admin(email, fp):
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Admin is already set. Use `set_admin.py` on the server to change.")
        return

    dc_helpers._send(bot, accid, msg.chat_id,
          f"✅ You are now the admin!\n\nEmail: `{email}`\nFingerprint: `{fp[-8:]}`")

@config.dc_cli.on(events.NewMessage(command="/bounce"))
def bounce_command(bot, accid, event, skip_cooldown: bool = False):
    msg = event.msg
    
    # Allow everyone to use /bounce, but with a cooldown (admins are exempt)
    is_admin = dc_helpers._is_dc_admin(bot, accid, msg.from_id)
    now = time.time()
    
    if not is_admin and not skip_cooldown:
        last_bounce = state._chat_bounce_anti_spam.get(msg.chat_id, 0)
        diff = now - last_bounce
        if diff < config.BOUNCE_COOLDOWN_SECONDS:
            remaining_sec = max(1, int(config.BOUNCE_COOLDOWN_SECONDS - diff))
            dc_helpers._queue_delayed_command(bot, accid, msg, "bounce", remaining_sec, bounce_command, bot, accid, event, skip_cooldown=True)
            return

    query = event.payload.strip() if event.payload else ""
    
    # Check if this is a reply to another message
    target_contact_id = None
    if hasattr(msg, "quote") and msg.quote and isinstance(msg.quote, dict):
        quote_msg_id = msg.quote.get('message_id')
        if quote_msg_id:
            try:
                quoted_msg = bot.rpc.get_message(accid, quote_msg_id)
                if quoted_msg.from_id > 9:
                    target_contact_id = quoted_msg.from_id
            except Exception:
                pass

    if target_contact_id or query:
        matched_contacts = []
        if target_contact_id:
            try:
                contact = bot.rpc.get_contact(accid, target_contact_id)
                matched_contacts = [contact]
            except Exception as e:
                config.logger.error(f"Failed to get contact for quote target {target_contact_id}: {e}")
        else:
            clean_query = query.lstrip('@').lower()
            # Cached member list, contacts fetched in one batch (not one get_contact per member)
            for contact_id, contact in dc_helpers.get_chat_members(bot, accid, msg.chat_id, include_self=False) or []:
                try:
                    contact_name = (contact.name or "").lower()
                    contact_display = (contact.display_name or "").lower()
                    contact_address = (contact.address or "").lower()
                    contact_id_str = str(contact_id)

                    if (clean_query == contact_id_str or
                        clean_query in contact_name or
                        clean_query in contact_display or
                        clean_query in contact_address.split('@')[0] or
                        clean_query in contact_address):
                        matched_contacts.append(contact)
                except Exception:
                    continue

        if not matched_contacts:
            dc_helpers._send(bot, accid, msg.chat_id, f"🔍 User '{query}' was not found in this chat.", reply_to_id=msg.id)
            return

        # Update timestamp for cooldown since this was a successful check
        state._chat_bounce_anti_spam[msg.chat_id] = now

        report_lines = []
        for contact in matched_contacts:
            name = contact.name or contact.display_name or "Unknown"
            address = contact.address or "no_email@example.com"
            last_seen = contact.last_seen if hasattr(contact, "last_seen") else contact.get("last_seen", 0)
            
            # Ensure contact first-seen tracking is updated
            database.ensure_contact_first_seen(contact.id, now)
            age = dc_helpers._get_contact_age_indicator(contact.id)
            badges = dc_helpers._get_user_badges(bot, accid, contact.id, contact=contact)
            badge_str = f" {badges}" if badges else ""
            
            if last_seen == 0:
                report_lines.append(f"• /contact{contact.id} {age} **{name}**{badge_str} ({address}) — [never seen]")
            else:
                date_str = datetime.fromtimestamp(last_seen).strftime("%-d %b %Y")
                days_ago = int((now - last_seen) / (24 * 3600))
                if days_ago == 0:
                    seen_str = "today"
                elif days_ago == 1:
                    seen_str = "yesterday"
                else:
                    seen_str = f"{days_ago}d ago"
                report_lines.append(f"• /contact{contact.id} {age} **{name}**{badge_str} ({address}) — last seen {date_str} ({seen_str})")

        if len(matched_contacts) > 1:
            report = f"🔍 **Activity Check Matches ({len(matched_contacts)}):**\n\n" + "\n".join(report_lines)
        else:
            report = f"ℹ️ **Activity Check:**\n" + "\n".join(report_lines)

        dc_helpers._send(bot, accid, msg.chat_id, report)
        return

    # Update timestamp
    state._chat_bounce_anti_spam[msg.chat_id] = now

    autokick_days = database.get_chat_autokick(msg.chat_id)
    if autokick_days > 0:
        overview = moderation._get_chat_autokick_overview(bot, accid, msg.chat_id, autokick_days)
        warn_candidates = overview["warn_candidates"]
        warn_threshold = dc_helpers._get_chat_autokick_warn_threshold(autokick_days)
        monitored_days = overview["monitored_days"]
        silent_count = overview["silent_count"]
        active_count = overview["active_count"]
        total_members = overview["total_members"]
        earliest_warn = overview["earliest_warn_days"]

        if warn_candidates:
            lines = []
            for c in warn_candidates:
                remaining = max(1, autokick_days - c["inactive_days"])
                badges = dc_helpers._get_user_badges(bot, accid, c["id"])
                badge_str = f" {badges}" if badges else ""
                lines.append(f"• /contact{c['id']} **{c['name']}**{badge_str} ({c['address']}) — {c['reason']} ({remaining}d remaining)")
            days_left = autokick_days - warn_threshold
            unit_str = f"<{days_left}d" if days_left > 1 else "<1d"
            report = (
                f"⚠️ **Inactivity Warning ({unit_str} until auto-kick):**\n"
                f"Auto-kick threshold for this group: **{autokick_days} days** (warning at > {warn_threshold} days).\n"
                f"Monitoring this group for: **{monitored_days} days**.\n\n"
                + "\n".join(lines)
            )
            if silent_count > 0 and earliest_warn is not None:
                report += f"\n\n_⏳ Plus {silent_count} other member(s) under observation (never seen, earliest warning in {earliest_warn}d)._"
            dc_helpers._send(bot, accid, msg.chat_id, report)
        else:
            if silent_count > 0 and earliest_warn is not None:
                report = (
                    f"ℹ️ **Activity Check & Auto-kick Status**\n"
                    f"• Monitoring this group for: **{monitored_days} days** (threshold: **{autokick_days}d**, warnings start at **{warn_threshold}d**)\n"
                    f"• Active members recently: **{active_count}**\n\n"
                    f"⏳ **Observation in progress:**\n"
                    f"**{silent_count} member(s)** have not posted since monitoring began.\n"
                    f"Earliest warnings will start in **{earliest_warn} days** (at day {warn_threshold} of observation)."
                )
                dc_helpers._send(bot, accid, msg.chat_id, report)
            else:
                dc_helpers._send(bot, accid, msg.chat_id, f"✅ All {total_members} members are active (posted within the last {autokick_days} days).")
    else:
        report = moderation._check_chat_inactivity(bot, accid, msg.chat_id)
        if report:
            dc_helpers._send(bot, accid, msg.chat_id, report)
        else:
            dc_helpers._send(bot, accid, msg.chat_id, "✅ All users are active or this is not a group chat.")

SLAP_SCAN_LIMIT = 1000  # how many recent messages /slap searches for the target


@config.dc_cli.on(events.NewMessage(command="/slap"))
def slap_command(bot, accid, event, skip_cooldown: bool = False):
    msg = event.msg
    now = time.time()
    if not dc_helpers._is_dc_admin(bot, accid, msg.from_id) and not skip_cooldown:
        last_slap = state._chat_slap_anti_spam.get(msg.chat_id, 0)
        diff = now - last_slap
        if diff < config.SLAP_COOLDOWN_SECONDS:
            remaining_sec = max(1, int(config.SLAP_COOLDOWN_SECONDS - diff))
            dc_helpers._queue_delayed_command(bot, accid, msg, "slap", remaining_sec, slap_command, bot, accid, event, skip_cooldown=True)
            return

    state._chat_slap_anti_spam[msg.chat_id] = now
    # The member and message reads below are many RPC calls in a big group: off the event thread
    dc_helpers.run_heavy(bot, accid, msg, "slap", _slap_work, bot, accid, event, now)


def _slap_work(bot, accid, event, now):
    msg = event.msg
    query = event.payload.strip() if event.payload else ""

    # Check if this is a reply to another message
    target_contact_id = None
    target_msg_id = None
    if hasattr(msg, "quote") and msg.quote and isinstance(msg.quote, dict):
        quote_msg_id = msg.quote.get('message_id')
        if quote_msg_id:
            try:
                quoted_msg = bot.rpc.get_message(accid, quote_msg_id)
                if quoted_msg.from_id > 9 or quoted_msg.from_id == config.DC_CONTACT_ID_SELF:
                    target_contact_id = quoted_msg.from_id
                    target_msg_id = quote_msg_id
            except Exception:
                pass

    if not query and not target_msg_id:
        dc_helpers._send(bot, accid, msg.chat_id, "Usage: /slap <username> (or reply to a message)", reply_to_id=msg.id)
        return

    found_msg_id = target_msg_id
    matched_contact = None

    if target_contact_id:
        try:
            matched_contact = bot.rpc.get_contact(accid, target_contact_id)
        except Exception as e:
            config.logger.error(f"Failed to get contact for slap quote target {target_contact_id}: {e}")

    if not matched_contact and query:
        clean_query = query.lstrip('@').lower()
        # Members first (one cached read of the member list), then the latest message of one of the
        # matching members, read in batches: it used to be two RPC calls per message of the last 1,000
        members = dc_helpers.get_chat_members(bot, accid, msg.chat_id)
        if members is None:
            dc_helpers._send(bot, accid, msg.chat_id, "❌ Failed to retrieve messages in this chat.")
            return
        matches = {}
        for contact_id, contact in members:
            if contact_id <= 9 and contact_id != config.DC_CONTACT_ID_SELF:
                continue
            contact_name = (contact.name or "").lower()
            contact_display = (contact.display_name or "").lower()
            contact_address = (contact.address or "").lower()
            if (clean_query == str(contact_id) or
                clean_query in contact_name or
                clean_query in contact_display or
                clean_query in contact_address.split('@')[0] or
                clean_query in contact_address):
                matches[contact_id] = contact
        if matches:
            try:
                for mid, m in dc_helpers.iter_recent_messages(bot, accid, msg.chat_id, SLAP_SCAN_LIMIT):
                    if dc_helpers.contact_attr(m, "from_id") in matches:
                        found_msg_id = mid
                        matched_contact = matches[dc_helpers.contact_attr(m, "from_id")]
                        break
            except Exception as e:
                config.logger.error(f"Failed to scan messages in chat {msg.chat_id} for /slap: {e}")
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Failed to retrieve messages in this chat.")
                return

    try:
        sender_contact = bot.rpc.get_contact(accid, msg.from_id)
        sender_name = sender_contact.name or sender_contact.display_name or sender_contact.address or "Unknown"
    except Exception:
        sender_name = "Unknown"

    if found_msg_id and matched_contact:
        target_name = matched_contact.name or matched_contact.display_name or matched_contact.address or query
        reply_text = f"_{sender_name} slaps {target_name} around a bit with a large trout_"
        dc_helpers._send(bot, accid, msg.chat_id, reply_text, reply_to_id=found_msg_id)
    else:
        if query:
            reply_text = f"_{sender_name} slaps themself around a bit with a large trout_"
            dc_helpers._send(bot, accid, msg.chat_id, reply_text)
        else:
            dc_helpers._send(bot, accid, msg.chat_id, "Usage: /slap <username> (or reply to a message)", reply_to_id=msg.id)

@config.dc_cli.on(events.NewMessage(command="/me"))
def me_command(bot, accid, event):
    msg = event.msg
    query = dc_helpers.quote_untrusted(event.payload, config.ME_MAX_TEXT)
    if not query:
        return

    now = time.time()
    if (now - state._chat_me_anti_spam.get(msg.chat_id, 0) < config.ME_COOLDOWN_SECONDS
            and not dc_helpers._is_dc_admin(bot, accid, msg.from_id)):
        dc_helpers._react(bot, accid, msg.id, "⏳")
        return
    state._chat_me_anti_spam[msg.chat_id] = now

    try:
        sender_contact = bot.rpc.get_contact(accid, msg.from_id)
        sender_name = sender_contact.name or sender_contact.display_name or sender_contact.address or "Unknown"
    except Exception:
        sender_name = "Unknown"

    reply_text = f"_{dc_helpers.one_line(sender_name, 60)} {query}_"
    dc_helpers._send(bot, accid, msg.chat_id, reply_text)

@config.dc_cli.on(events.NewMessage(command="/away"))
def away_command(bot, accid, event):
    msg = event.msg
    text = dc_helpers.quote_untrusted(event.payload, config.AWAY_MAX_TEXT)
    
    try:
        sender_contact = bot.rpc.get_contact(accid, msg.from_id)
        sender_name = sender_contact.name or sender_contact.display_name or sender_contact.address or "Unknown"
    except Exception:
        sender_name = "Unknown"

    if text:
        database.set_away_status(msg.from_id, text)
        reply_text = f"_{sender_name} is now away: {text}_"
        dc_helpers._send(bot, accid, msg.chat_id, reply_text)
    else:
        away_info = database.get_away_status_details(msg.from_id)
        if away_info:
            current_status, _ = away_info
            dc_helpers._send(bot, accid, msg.chat_id, f"ℹ️ You are currently away: _{current_status}_\n\nTo update your status, use `/away <message>`.\nTo clear your status and mark yourself back, use `/back`.")
        else:
            dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ You are not currently away.\n\nUsage: `/away <message>` — set your away status.\nExample: `/away at lunch until 2pm`")

@config.dc_cli.on(events.NewMessage(command="/back"))
def back_command(bot, accid, event):
    msg = event.msg
    
    try:
        sender_contact = bot.rpc.get_contact(accid, msg.from_id)
        sender_name = sender_contact.name or sender_contact.display_name or sender_contact.address or "Unknown"
    except Exception:
        sender_name = "Unknown"

    try:
        recipients = database.get_notified_recipients(msg.from_id)
    except Exception as e:
        config.logger.error(f"Error getting notified recipients: {e}")
        recipients = []

    database.remove_away_status(msg.from_id)
    reply_text = f"_{sender_name} is back_"
    dc_helpers._send(bot, accid, msg.chat_id, reply_text)

    # Notify recipients in PM
    for recipient_id in recipients:
        try:
            private_chat_id = bot.rpc.create_chat_by_contact_id(accid, recipient_id)
            dc_helpers._send(bot, accid, private_chat_id, f"_{sender_name} is back_")
        except Exception as e:
            config.logger.error(f"Error notifying recipient {recipient_id} that sender is back: {e}")

@config.dc_cli.on(events.NewMessage(command="/search"))
def search_command(bot, accid, event, skip_cooldown: bool = False):
    msg = event.msg
    
    # 1. Check if this is a global search (admin in private chat) or a local group search
    try:
        chat = bot.rpc.get_basic_chat_info(accid, msg.chat_id)
        chat_type = chat.get('chat_type', 'Single') if isinstance(chat, dict) else getattr(chat, 'chat_type', 'Single')
    except Exception as e:
        config.logger.error(f"Failed to get chat info for {msg.chat_id}: {e}")
        chat_type = 'Single'

    is_admin = dc_helpers._is_dc_admin(bot, accid, msg.from_id)
    
    global_search = False
    if str(chat_type) not in {"Group", "Mailinglist", "OutBroadcast", "InBroadcast"}:
        if not is_admin:
            dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ Global search is only available for the bot administrator.")
            return
        global_search = True

    self_addr = ""
    try:
        self_addr = dc_fingerprint.get_self_addr(bot.rpc, accid).lower()
    except Exception:
        pass

    # 2. Check cooldown (admins/global searches are exempt)
    now = time.time()
    if not global_search and not is_admin and not skip_cooldown:
        last_search = state._chat_search_anti_spam.get(msg.chat_id, 0)
        diff = now - last_search
        if diff < config.SEARCH_COOLDOWN_SECONDS:
            remaining_sec = max(1, int(config.SEARCH_COOLDOWN_SECONDS - diff))
            dc_helpers._queue_delayed_command(bot, accid, msg, "search", remaining_sec, search_command, bot, accid, event, skip_cooldown=True)
            return

    # 3. Parse and validate queries
    payload_str = event.payload.strip() if event.payload else ""
    queries = [q.lower() for q in payload_str.split() if q]

    # Check if this is a reply to another message
    has_reply = False
    quoted_emails = []
    if hasattr(msg, "quote") and msg.quote and isinstance(msg.quote, dict):
        quoted_text = msg.quote.get("text", "")
        if quoted_text:
            has_reply = True
            # Extract email addresses and domain-like patterns (e.g. @domain.com or full emails) from the quoted text
            found_emails = re.findall(r'(?:[a-zA-Z0-9_.+-]+)?@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', quoted_text)
            for email in found_emails:
                email_lower = email.lower().strip()
                if email_lower not in queries:
                    quoted_emails.append(email_lower)
            
    queries.extend(quoted_emails)

    if not queries:
        if has_reply:
            dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ No email addresses or domains found in the quoted message to search for.")
        else:
            dc_helpers._send(bot, accid, msg.chat_id, "Usage: /search <query1> <query2> ... (supports domains and partial matches, e.g. /search @testrun.org) or reply to a message containing email addresses or domains.")
        return

    # Update cooldown timestamp for local searches
    if not global_search:
        state._chat_search_anti_spam[msg.chat_id] = now

    # Reading every member's addresses is many RPC calls: off the event thread
    dc_helpers.run_heavy(bot, accid, msg, "search", _search_work, bot, accid, msg, now, global_search, queries, self_addr)


def _search_work(bot, accid, msg, now, global_search, queries, self_addr):
    # Gather list of chats to search in
    group_chats = []
    GROUP_TYPES = {"Group", "Mailinglist", "OutBroadcast", "InBroadcast"}
    
    if global_search:
        try:
            all_chats = bot.rpc.get_chatlist_entries(accid, None, None, None)
        except Exception as e:
            config.logger.error(f"Failed to get chatlist entries: {e}")
            all_chats = []
            
        for chat_id in all_chats:
            if not isinstance(chat_id, int):
                continue
            try:
                c_info = bot.rpc.get_basic_chat_info(accid, chat_id)
                c_type = c_info.get('chat_type', 'Single') if isinstance(c_info, dict) else getattr(c_info, 'chat_type', 'Single')
                if str(c_type) in GROUP_TYPES:
                    chat_name = c_info.get('name') if isinstance(c_info, dict) else getattr(c_info, 'name', f"Group {chat_id}")
                    group_chats.append((chat_id, chat_name or f"Group {chat_id}"))
            except Exception as e:
                config.logger.error(f"Failed to get basic chat info for chat {chat_id} in global search: {e}")
    else:
        # Local group search
        try:
            c_info = bot.rpc.get_basic_chat_info(accid, msg.chat_id)
            chat_name = c_info.get('name') if isinstance(c_info, dict) else getattr(c_info, 'name', f"Group {msg.chat_id}")
            group_chats.append((msg.chat_id, chat_name or f"Group {msg.chat_id}"))
        except Exception as e:
            config.logger.error(f"Failed to get basic chat info for local chat {msg.chat_id}: {e}")
            group_chats.append((msg.chat_id, f"Group {msg.chat_id}"))

    found_users_map = {}
    
    for chat_id, chat_name in group_chats:
        # One cached member read per chat (contacts fetched in one batch), not one get_contact per member
        members = dc_helpers.get_chat_members(bot, accid, chat_id, include_self=False)
        if members is None:
            continue

        for contact_id, member_contact in members:
            if contact_id == config.DC_CONTACT_ID_SELF:
                continue
            
            # If already processed, we just record the group name
            if contact_id in found_users_map:
                if chat_name not in found_users_map[contact_id]["groups"]:
                    found_users_map[contact_id]["groups"].append(chat_name)
                continue

            try:
                contact = member_contact
                if contact.address and contact.address.lower() == "deltachat@system.local":
                    continue # Ignore system contact

                # Get name and primary address
                name = contact.name or contact.display_name or "Unknown"
                primary_addr = contact.address or ""
                
                # Get all addresses associated with this contact from various sources
                all_addresses = {primary_addr.lower().strip()} if primary_addr else set()
                try:
                    enc_info = dc_helpers.get_contact_enc_info(bot, accid, contact_id)
                    if enc_info:
                        emails = re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', enc_info)
                        for e in emails:
                            addr_lower = e.lower().strip()
                            if addr_lower != self_addr and addr_lower != "deltachat@system.local":
                                all_addresses.add(addr_lower)
                except Exception:
                    pass

                # Substring match (case-insensitive) for any query in any of the addresses
                matched = False
                for query in queries:
                    for addr in all_addresses:
                        if query in addr:
                            matched = True
                            break
                    if matched:
                        break
                
                if matched:
                    if isinstance(contact, dict):
                        last_seen = contact.get("last_seen", 0)
                    else:
                        last_seen = getattr(contact, "last_seen", 0)

                    if last_seen == 0:
                        status = "never seen"
                    else:
                        date_str = datetime.fromtimestamp(last_seen).strftime("%-d %b %Y")
                        days_ago = int((now - last_seen) / (24 * 3600))
                        status = f"last seen {date_str}, {days_ago}d ago"

                    # Format the list of addresses (primary first)
                    display_addrs = [primary_addr] if primary_addr else []
                    for addr in sorted(all_addresses):
                        if primary_addr and addr != primary_addr.lower().strip() and addr not in display_addrs:
                            display_addrs.append(addr)
                        elif not primary_addr and addr not in display_addrs:
                            display_addrs.append(addr)
                    addrs_str = ", ".join(display_addrs)
                    
                    # Track first-seen and get age indicator
                    database.ensure_contact_first_seen(contact_id, now)
                    age = dc_helpers._get_contact_age_indicator(contact_id)
                    badges = dc_helpers._get_user_badges(bot, accid, contact_id, contact=contact)

                    found_users_map[contact_id] = {
                        "name": name,
                        "addrs_str": addrs_str,
                        "status": status,
                        "age": age,
                        "badges": badges,
                        "groups": [chat_name]
                    }
            except Exception as e:
                config.logger.error(f"Error checking contact {contact_id} in search: {e}")

    queries_str = ", ".join(f"'{q}'" for q in queries)
    
    if found_users_map:
        if global_search:
            reply = f"🔍 **Global Search Results for {queries_str} ({len(found_users_map)}):**\n\n"
            for contact_id, info in found_users_map.items():
                groups_str = ", ".join(info["groups"])
                badge_str = f" {info['badges']}" if info.get('badges') else ""
                reply += f"• /contact{contact_id} {info['age']} **{info['name']}**{badge_str} ({info['addrs_str']}) [{info['status']}]\n  ↳ Groups: {groups_str}\n"
        else:
            reply = f"🔍 **Search Results for {queries_str} ({len(found_users_map)}):**\n\n"
            for contact_id, info in found_users_map.items():
                badge_str = f" {info['badges']}" if info.get('badges') else ""
                reply += f"• /contact{contact_id} {info['age']} **{info['name']}**{badge_str} ({info['addrs_str']}) [{info['status']}]\n"
        
        dc_helpers._send(bot, accid, msg.chat_id, reply)
    else:
        if global_search:
            dc_helpers._send(bot, accid, msg.chat_id, f"🔍 No members matching {queries_str} found in any group chats.")
        else:
            dc_helpers._send(bot, accid, msg.chat_id, f"🔍 No members matching {queries_str} found in this group.")

HELP_PRIVATE_NOTE = "\n\n💬 Sent privately because you asked in a group. Use /help@bouncer there to show it to everyone."


def _get_help_chat_id(bot, accid, msg):
    """Plain /help in a group is answered privately to the sender so several bots
    don't flood the group; /help@<bot> is still answered in the group itself."""
    cmd = msg.text.split(maxsplit=1)[0] if msg.text else ""
    if "@" in cmd:
        return msg.chat_id
    try:
        chat = bot.rpc.get_basic_chat_info(accid, msg.chat_id)
        chat_type = chat.get('chat_type', 'Single') if isinstance(chat, dict) else getattr(chat, 'chat_type', 'Single')
    except Exception:
        chat_type = 'Single'
    if str(chat_type) == "Single":
        return msg.chat_id
    return bot.rpc.create_chat_by_contact_id(accid, msg.from_id)


def _meet_help() -> str:
    if database.get_config("meets_enabled") != "1":
        return ""
    return ("/meet — Start a voice meeting (the bot calls everyone in and mixes).\n"
            "/join <id> — Join a meeting; the bot calls you.\n"
            "/meetclose, /meetnew — Close your meeting, or restart it with a new link.\n"
            "/radio [number|off] — Meeting radio: list the stations, play one in this chat's meeting, stop.\n"
            "/play [off] — Reply to an audio or video message to play its sound in the meeting.\n")


@config.dc_cli.on(events.NewMessage(command="/help"))
def help_command(bot, accid, event):
    msg = event.msg
    contact = bot.rpc.get_contact(accid, msg.from_id)
    sender_email = contact.address
    
    try:
        status_text = bot.rpc.get_config(accid, "selfstatus")
    except Exception:
        status_text = os.environ.get("STATUS_TEXT")
    if not status_text:
        status_text = f"I monitor groups and report inactive users (no activity for {config.INACTIVITY_DAYS_THRESHOLD} days)."

    help_text = (
        f"🤖 **Delta Chat Bouncer Bot v{config.VERSION}**\n\n"
        f"👋 Hi {sender_email}!\n\n"
        f"{status_text}\n\n"
        f"**Commands:**\n"
        f"/bounce [username] — Show user activity, or list members near auto-kick threshold in group.\n"
        f"/search [query1] ... — Search members by email/domain (e.g. @testrun.org) or reply to a message.\n"
        f"/relays — Find group members using public Russian mail providers (Yandex, Mail.ru, etc.) and members whose relay is unreachable.\n"
        f"/top    — Show top 10 posters in the last 24 hours.\n"
        f"/invite — Generate an invite link/QR code for this group.\n"
        f"/newgroup <name> — Create a new group with me in it and get its join link.\n"
        f"/slap <username> — Reply to the user's last message with a trout slap.\n"
        f"/me <action> — Perform an IRC-style action (e.g. /me waves).\n"
        f"/away <text> — Set your away status, auto-notifying anyone who mentions you or replies.\n"
        f"/back — Clear your away status.\n"
        f"/contact<ID> — Share contact card for the given member ID.\n"
        f"/faq [topic] — List this group's FAQ topics, or show one answer. Sending a topic name also shows its answer.\n"
        f"/save <topic> — Reply to a message to save it as the answer ({{faq}} = topic list, {{name}} = asker's name).\n"
        f"/remove <topic> — Delete a FAQ topic (its author or the bot admin).\n"
        f"/help   — This message.\n"
        f"/chats  — Show catalog of available chats.\n"
        f"/dchannels — Show catalog of available channels.\n"
        f"/chatadd [desc] — Submit this group to the chat catalog (reviewed by the admin).\n"
        f"/dchanneladd <link> — Submit a channel to the channel catalog (reviewed by the admin).\n"
        f"/chatreport<ID> / /dchannelreport<ID> <reason> — Report a catalog entry as spam or scam.\n"
        f"/cmpinglist [🇷🇺|ru] — Show monitored servers, optionally only those in one country.\n"
        f"/cmpingstatus [server] — Show monitoring results (optional filter).\n"
        f"/cmpingfail [server] — Show currently failed links (optional filter).\n"
        f"/cmpingevents [id] — Show CMPing incident log or incident details.\n"
        f"/cmpinghistory [server] — Show downtime history for monitored servers.\n"
        f"/cmping <server1> ... — Ping relays to/from specified servers.\n"
        f"/cmcall <server1> [server2] — Test a Delta Chat call between relays.\n"
        f"/callstats — Your echo call results.\n"
        f"{_meet_help()}"
        f"/cmcallstatus [server] — Call monitoring results between relays.\n"
        f"/cmcallhistory [server] — Call incidents (failing / degraded) per relay.\n"
        f"📞 Call me — I answer, echo your voice back and send call statistics (calls are not recorded).\n"
        f"/virus <url> — Scan URL or replied file/link with VirusTotal.\n"
        f"/ip <IP | prefix | AS | domain> — IP / network / AS / host lookup (or reply to a message containing one).\n"
        f"/dns <domain> [TYPE] [@server|@auth] — DNS report (mail, chatmail checks) or one record type, like dig (also /dig).\n"
        f"/host <domain | IP> [@server|@auth] — Addresses and mail servers (A, AAAA, MX), or reverse DNS, like host.\n"
        f"/whois <domain | IP | AS> — Registrar, expiry, owner; for IP / AS the holder and abuse contact.\n"
        f"/sticker — Make a sticker of a replied or attached image; a GIF, video, animated WebP or .tgs gives an animated one.\n"
        f"/stickernobg — The same with the background removed.\n\n"
        f"/donate — Support development ❤️\n\n"
        f"💡 _Commands have a 1-minute cooldown per group (15s for cmping/slap/stickernobg, 60s for cmcall, 10s for search, 5s for sticker; admins are exempt). /ip and /virus run one lookup at a time for everyone, 15s apart._\n\n"
        f"🤖 **Source:** Run your own bot: https://git.gluek.info/gluek/deltachat_bouncer"
    )
    
    admin_email = database.get_config("admin_dc_email")
    admin_fp = database.get_admin_fingerprint()
    is_actually_admin = dc_helpers._is_dc_admin(bot, accid, msg.from_id)
    
    if not admin_email:
        help_text += "\n\n/initadmin — Claim bot ownership"
    elif is_actually_admin:
        fp_suffix = f" ({admin_fp[-8:].upper()})" if admin_fp else ""
        help_text += f"\n\n👑 **Admin:** `{admin_email}`{fp_suffix}"
        help_text += "\n\n**Admin Commands:**\n"
        help_text += "/transports — Show configured mail relays & stats\n"
        help_text += "/addtransport — Add a backup mail relay\n"
        help_text += "/rmtransport <addr> — Remove a mail relay\n"
        help_text += "/autokick [on/off/days/ignore/unignore] — Auto-kick inactive members with warnings & fingerprint ignore\n"
        help_text += "/kick <user_id> — Remove a member from the current group\n"
        help_text += "/ban <user|ID|fingerprint> / /unban <...> — Remove someone from all groups the bot is in and keep them out (reply works too; /ban alone lists)\n"
        help_text += "/chatadd [desc] — Add current chat to catalog\n"
        help_text += "/chatremove — Remove current chat from catalog\n"
        help_text += "/chatdesc<ID> <text> — Update chat description\n"
        help_text += "/private <on/off> — Toggle privacy of current chat\n"
        help_text += "/welcome [on/off/...] — Manage welcome message for new members\n"
        help_text += "/dchanneladd <URL> — Join and add a channel to the catalog\n"
        help_text += "/dchannelremove [ID] — Remove channel from catalog\n"
        help_text += "/dchanneldesc<ID> <text> — Update channel description\n"
        help_text += "/dchannelpub<ID>on / /dchannelpub<ID>off — Toggle channel public catalog visibility\n"
        help_text += "/catalogqueue — Catalog submissions waiting for review\n"
        help_text += "/chatapprove<ID> / /dchannelapprove<ID> — Approve a submission (or keep a reported entry)\n"
        help_text += "/chatreject<ID> / /dchannelreject<ID> [reason] — Reject and remove a submission\n"
        help_text += "/chatban<ID> / /dchannelban<ID> [reason] — Reject and ban the submitter\n"
        help_text += "/dchannelweb<ID>on / off — Web preview, RSS and Fediverse for a channel\n"
        help_text += "/catalogsubmit [on/off] — Catalog submissions by users\n"
        help_text += "/catalogban <addr> / /catalogunban <addr> — Ban or unban a submitter\n"
        help_text += "/ruwhitelist [ip|domains] [on|off] — RU mobile whitelist checks in /ip and /dns\n"
        help_text += "/url [base_url] — Set/view base web URL for channel previews\n"
        help_text += "/cmpingadd <server> — Add server to connectivity monitoring\n"
        help_text += "/cmpingdel <server> — Remove server from monitoring\n"
        help_text += "/cmreport <on/off> — Toggle monitoring alerts (messages and calls) in this chat\n"
        help_text += "/cmcallskip [server] — Exclude a server from call monitoring (no arg: list)\n"
        help_text += "/cmcallunskip <server> — Put a server back into call monitoring\n"
        help_text += "/addsource <link> token=<token> [name] — Pair with an Uptime node (verdicts: unreachable from this bot only)\n"
        help_text += "/sources — Paired Uptime nodes (state, last answer)\n"
        help_text += "/rmsource <name|key digits> — Remove a paired Uptime node\n"
        help_text += "/meets [on|off] — Voice meetings switch (off by default, CPU-heavy)\n"
        help_text += "/meetclose <id> — Close any meeting to free its places (ids from /meets)\n"
        help_text += "/radioadd <url> [name] — Add a meeting radio station (stream URL)\n"
        help_text += "/radiodel <number> — Remove a meeting radio station"


    chat_id = _get_help_chat_id(bot, accid, msg)
    if chat_id != msg.chat_id:
        help_text += HELP_PRIVATE_NOTE
    dc_helpers._send(bot, accid, chat_id, help_text)

@config.dc_cli.on(events.NewMessage(command="/donate"))
def donate_command(bot, accid, event):
    msg = event.msg
    dc_helpers._send(bot, accid, msg.chat_id,
          "❤️ **Support Bot Development**\n\n"
          "If you find this bot useful, you can support its development:\n\n"
          "☕️ Ko-fi: https://ko-fi.com/gluek (🌍 world cards, paypal)\n"
          "🚀 Tribute: https://web.tribute.tg/d/IWb (🇷🇺 russian cards, SBP)\n\n"
          "Thank you! 🙏")

def _qr_to_invite_link(qrdata: str) -> str:
    """Turn securejoin QR data into a clickable https://i.delta.chat/# link
    (older cores return OPEN-CHAT:/OPEN:/dcqr:// forms, newer ones the link itself)."""
    for prefix in ("OPEN-CHAT:", "OPEN:", "dcqr://"):
        if qrdata.startswith(prefix):
            return "https://i.delta.chat/#" + qrdata[len(prefix):]
    return qrdata


@config.dc_cli.on(events.NewMessage(command="/invite"))
def invite_command(bot, accid, event, skip_cooldown: bool = False):
    msg = event.msg
    
    # 1. Check if this is a group chat
    try:
        chat = bot.rpc.get_basic_chat_info(accid, msg.chat_id)
        chat_type = chat.get('chat_type', 'Single') if isinstance(chat, dict) else getattr(chat, 'chat_type', 'Single')
    except Exception as e:
        config.logger.error(f"Failed to get chat info for {msg.chat_id}: {e}")
        return

    if str(chat_type) not in {"Group", "Mailinglist", "OutBroadcast", "InBroadcast"}:
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Invite links can only be generated for group chats.")
        return

    # 2. Check cooldown (admins are exempt)
    is_admin = dc_helpers._is_dc_admin(bot, accid, msg.from_id)
    now = time.time()
    
    if not is_admin and not skip_cooldown:
        last_check = state._chat_invite_anti_spam.get(msg.chat_id, 0)
        diff = now - last_check
        if diff < config.BOUNCE_COOLDOWN_SECONDS:
            remaining_sec = max(1, int(config.BOUNCE_COOLDOWN_SECONDS - diff))
            dc_helpers._queue_delayed_command(bot, accid, msg, "invite", remaining_sec, invite_command, bot, accid, event, skip_cooldown=True)
            return

    # Update cooldown timestamp
    state._chat_invite_anti_spam[msg.chat_id] = now

    try:
        # Generate securejoin QR link
        qrdata = bot.rpc.get_chat_securejoin_qr_code(accid, msg.chat_id)
        
        invite_link = _qr_to_invite_link(qrdata)

        # Check if chat is private in our catalog
        catalog_chat = database.get_catalog_chat_by_chat_id(msg.chat_id)
        is_private = catalog_chat and catalog_chat['is_private']
        
        chat_name = chat.get('name') if isinstance(chat, dict) else getattr(chat, 'name', 'Group')
        
        if is_private:
            invite_text = (
                f"👥 **Single-use invite link to group: {chat_name}**\n\n"
                f"Scan the QR code or click the link below to join:\n"
                f"{invite_link}\n\n"
                f"⚠️ This invite link is single-use and will be invalidated after one connection."
            )
        else:
            invite_text = (
                f"👥 **Invite to group: {chat_name}**\n\n"
                f"Scan the QR code or click the link below to join:\n"
                f"{invite_link}"
            )
        
        # Try to generate QR code image
        temp_path = None
        sent_msg_id = None
        try:
            qr = qrcode.QRCode(version=1, box_size=10, border=4)
            qr.add_data(qrdata)
            qr.make(fit=True)
            img = qr.make_image(fill_color="black", back_color="white")
            
            # Create a temporary file
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
                img.save(f, format="PNG")
                temp_path = f.name
            
            # Send file + text
            # wait: the id is stored for the invite's expiry, and the QR file is deleted below
            sent_msg_id = dc_helpers.queue_msg(bot, accid, msg.chat_id, MsgData(file=temp_path, text=invite_text), wait=True)
            
        except Exception as qr_err:
            config.logger.warning(f"Could not generate QR image, falling back to text message: {qr_err}")
            sent_msg_id = dc_helpers._send(bot, accid, msg.chat_id, invite_text, wait=True)
        finally:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.unlink(temp_path)
                except Exception as e:
                    config.logger.warning(f"Failed to delete temp QR image file {temp_path}: {e}")
                    
        if is_private and sent_msg_id:
            database.update_catalog_chat_invite_link(msg.chat_id, qrdata, sent_msg_id)
                    
    except Exception as e:
        config.logger.error(f"Failed to generate invite: {e}")
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Failed to generate invite link. Please try again later.")

def _newgroup_refusal(sender_id: int, now: float) -> str | None:
    """Why this sender may not create a group now (age, daily caps), or None."""
    first_seen = database.get_contact_first_seen(sender_id)
    if first_seen is None:
        database.ensure_contact_first_seen(sender_id, now)
        age_days = 0.0
    else:
        age_days = max(0.0, (now - first_seen) / 86400)
    if age_days < config.NEWGROUP_MIN_AGE_DAYS:
        wait_days = max(1, int(config.NEWGROUP_MIN_AGE_DAYS - age_days + 0.999))
        return (f"⏳ Groups can be created by contacts I have known for at least {config.NEWGROUP_MIN_AGE_DAYS:g} "
                f"days. Please try again in {wait_days} day(s).")
    since = now - 86400
    if config.NEWGROUP_MAX_PER_DAY > 0 and database.count_created_groups(since, sender_id) >= config.NEWGROUP_MAX_PER_DAY:
        return f"⏳ You can create at most {config.NEWGROUP_MAX_PER_DAY} groups a day. Please try again tomorrow."
    if config.NEWGROUP_MAX_PER_DAY_TOTAL > 0 and database.count_created_groups(since) >= config.NEWGROUP_MAX_PER_DAY_TOTAL:
        return "⏳ Too many groups were created today. Please try again tomorrow."
    return None


@config.dc_cli.on(events.NewMessage(command="/newgroup"))
def newgroup_command(bot, accid, event):
    """Create a new group with the bot in it and reply with its join link.
    Plain /newgroup is always handled here, also where Ntfy Bot is a member."""
    msg = event.msg
    group_name = (event.payload or "").strip()
    if not group_name:
        dc_helpers._send(bot, accid, msg.chat_id, "Usage: `/newgroup <name>`\nExample: /newgroup Delta Cats")
        return

    # Cooldown per sender, not per chat: the point is to stop one user from making the
    # bot create many groups, and they could just switch chats. Admins are exempt.
    # No delayed queue like /invite: creating a group a minute later is not what anyone wants.
    now = time.time()
    is_admin = dc_helpers._is_dc_admin(bot, accid, msg.from_id)
    if not is_admin:
        diff = now - state._newgroup_anti_spam.get(msg.from_id, 0)
        if diff < config.NEWGROUP_COOLDOWN_SECONDS:
            remaining_sec = max(1, int(config.NEWGROUP_COOLDOWN_SECONDS - diff))
            dc_helpers._send(bot, accid, msg.chat_id, f"⏳ You can create another group in {remaining_sec}s.")
            return
        refusal = _newgroup_refusal(msg.from_id, now)
        if refusal:
            dc_helpers._send(bot, accid, msg.chat_id, refusal)
            return
    state._newgroup_anti_spam[msg.from_id] = now

    try:
        new_chat_id = bot.rpc.create_group_chat(accid, group_name, False)  # False = not protected
        invite_link = _qr_to_invite_link(bot.rpc.get_chat_securejoin_qr_code(accid, new_chat_id))
    except Exception as e:
        config.logger.error(f"Failed to create group {group_name!r}: {e}")
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Failed to create group. Please try again later.")
        return

    if not is_admin:
        try:
            database.record_created_group(new_chat_id, msg.from_id)
        except Exception as e:
            config.logger.error(f"/newgroup: could not record chat {new_chat_id}: {e}")
    config.logger.info(f"/newgroup: created chat {new_chat_id} {group_name!r} for contact {msg.from_id}")
    dc_helpers._send(bot, accid, msg.chat_id, f"✅ Group '{group_name}' created!\n\nJoin link: {invite_link}")


@config.dc_cli.on(events.NewMessage(command="/relays"))
def relays_command(bot, accid, event, skip_cooldown: bool = False):
    """Check group members for regular mail providers, including secondary transports."""
    msg = event.msg
    
    # Allow everyone to use /relays, but with a cooldown (admins are exempt)
    is_admin = dc_helpers._is_dc_admin(bot, accid, msg.from_id)
    now = time.time()
    
    if not is_admin and not skip_cooldown:
        last_check = state._chat_relays_anti_spam.get(msg.chat_id, 0)
        diff = now - last_check
        if diff < config.BOUNCE_COOLDOWN_SECONDS:
            remaining_sec = max(1, int(config.BOUNCE_COOLDOWN_SECONDS - diff))
            dc_helpers._queue_delayed_command(bot, accid, msg, "relays", remaining_sec, relays_command, bot, accid, event, skip_cooldown=True)
            return

    # Update timestamp
    state._chat_relays_anti_spam[msg.chat_id] = now
    # Reading every member's addresses is many RPC calls: off the event thread
    dc_helpers.run_heavy(bot, accid, msg, "relays", _relays_work, bot, accid, msg, now)


def _relays_work(bot, accid, msg, now):
    try:
        group_members = dc_helpers.get_chat_members(bot, accid, msg.chat_id, include_self=False)
        if group_members is None:
            raise RuntimeError("member list unavailable")
        found_users = []
        members = []  # (contact_id, name, relay domains) for the unreachable-relay block
        for contact_id, contact in group_members:
            if contact_id == config.DC_CONTACT_ID_SELF:
                continue

            if isinstance(contact, dict):
                primary_addr = contact.get("address", "no_address")
                name = contact.get("name") or contact.get("display_name") or "Unknown"
                last_seen = contact.get("last_seen", 0)
            else:
                primary_addr = getattr(contact, "address", "no_address")
                name = getattr(contact, "name", None) or getattr(contact, "display_name", None) or "Unknown"
                last_seen = getattr(contact, "last_seen", 0)
            
            if last_seen == 0:
                last_seen_str = "never seen"
            else:
                date_str = datetime.fromtimestamp(last_seen).strftime("%-d %b %Y")
                last_seen_str = date_str

            # Get all addresses associated with this contact from various sources
            all_addresses = {primary_addr.lower().strip()}
            relay_domains = set()
            try:
                # Encryption info typically lists all associated addresses (transports)
                enc_info = dc_helpers.get_contact_enc_info(bot, accid, contact_id)
                if enc_info:
                    # Extract emails using a standard pattern
                    emails = re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', enc_info)
                    for e in emails:
                        all_addresses.add(e.lower().strip())
                    relay_domains.update(relay_notes.parse_relay_domains(enc_info))
            except Exception:
                pass
            primary_domain = relay_notes.domain_of(primary_addr)
            if primary_domain:
                relay_domains.add(primary_domain)
            members.append((contact_id, name, sorted(relay_domains)))

            matching_addresses = []
            for addr in all_addresses:
                if '@' in addr:
                    domain = addr.split('@')[-1]
                    if domain in config.REGULAR_MAIL_DOMAINS:
                        matching_addresses.append(addr)
            
            if matching_addresses:
                found_users.append({
                    "name": name,
                    "primary": primary_addr,
                    "last_seen": last_seen_str,
                    "contact_id": contact_id,
                    "matches": sorted(list(set(matching_addresses)))
                })

        # The data is fetched already: keep the relay domains for the relay notes (one write)
        try:
            database.set_contact_relays_many([(cid, doms, now) for cid, _name, doms in members if doms])
        except Exception as e:
            config.logger.warning(f"/relays: could not cache relay domains: {e}")

        # Block 1: relays that have been down for hours (one downtime query for all down servers).
        # Only a known downtime past the same threshold as the relay notes counts: the monitor marks a
        # server unhealthy already when one pair loses a few pings (or when its partner is the dead
        # one), and that is not "unreachable". Grouped by relay, so one dead relay is one entry.
        all_domains = {d for _cid, _name, doms in members for d in doms}
        down = relay_notes.down_domains(all_domains, now=now, min_down=relay_notes.MIN_DOWN_SECONDS)
        by_relay = {}
        for contact_id, name, doms in members:
            for domain in doms:
                if domain in down:
                    by_relay.setdefault(domain, []).append((contact_id, name))
        unreachable = sorted(by_relay.items(), key=lambda kv: (down[kv[0]]["went_down_at"], kv[0]))

        # Block 1b: relays this bot cannot reach but other regions can (Uptime verdict), one read for all.
        # The wording never says the relay is down.
        elsewhere_rows = relay_notes.unreachable_domains(all_domains, now)
        by_elsewhere = {}
        for contact_id, name, doms in members:
            for domain in doms:
                if domain in elsewhere_rows and domain not in down:
                    by_elsewhere.setdefault(domain, []).append((contact_id, name))
        elsewhere = sorted(by_elsewhere.items(), key=lambda kv: (elsewhere_rows[kv[0]]["since"] or 0, kv[0]))

        if not found_users and not unreachable and not elsewhere:
            dc_helpers._send(bot, accid, msg.chat_id,
                             "✅ No group members with unreachable relays or public Russian mail providers found.")
            return

        blocks = []
        if unreachable:
            hours = relay_notes.MIN_DOWN_SECONDS // 3600
            block = f"🔴 **Unreachable relays ({len(unreachable)}):** down for {hours}h or more\n\n"
            for domain, people in unreachable[:relay_notes.LIST_RELAYS]:
                ev = down[domain]
                reason = relay_notes.short_reason(ev.get("error_msg"))
                reason_str = f" — {reason}" if reason else ""
                block += (f"• `{domain}`, down {relay_notes.format_duration(now - ev['went_down_at'])}"
                          f"{reason_str}\n")
                names = ", ".join(f"/contact{cid} **{name}**" for cid, name in people[:relay_notes.LIST_NAMES])
                more = len(people) - relay_notes.LIST_NAMES
                block += f"  {names}" + (f" and {more} more" if more > 0 else "") + "\n"
            if len(unreachable) > relay_notes.LIST_RELAYS:
                block += f"…and {len(unreachable) - relay_notes.LIST_RELAYS} more relays\n"
            blocks.append(block)

        if elsewhere:
            block = f"🟠 **Not reachable from this bot, up elsewhere ({len(elsewhere)}):** other regions reach them\n\n"
            for domain, people in elsewhere[:relay_notes.LIST_RELAYS]:
                row = elsewhere_rows[domain]
                up, total = verdict.regions_up(row)
                quorum = f", quorum {up}/{total} regions" if total else ""
                block += f"• `{domain}`, unreachable here for {relay_notes.format_duration(now - (row['since'] or now))}{quorum}\n"
                names = ", ".join(f"/contact{cid} **{name}**" for cid, name in people[:relay_notes.LIST_NAMES])
                more = len(people) - relay_notes.LIST_NAMES
                block += f"  {names}" + (f" and {more} more" if more > 0 else "") + "\n"
            if len(elsewhere) > relay_notes.LIST_RELAYS:
                block += f"…and {len(elsewhere) - relay_notes.LIST_RELAYS} more relays\n"
            blocks.append(block)

        if found_users:
            reply = f"⚠️ **Members with public Russian mail providers ({len(found_users)}):**\n\n"
            reply += "These users may experience delivery issues in large groups:\n\n"
            for user in found_users:
                matches_str = ", ".join(user["matches"])
                reply += f"• /contact{user['contact_id']} **{user['name']}** ({user['primary']}) [{user['last_seen']}] — {matches_str}\n"

            reply += "\nConsider asking them to use chatmail relays or private servers."
            blocks.append(reply)
        dc_helpers._send(bot, accid, msg.chat_id, "\n".join(blocks))

    except Exception as e:
        config.logger.error(f"Error in /relays command: {e}")
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Failed to check members. Please try again.")

@config.dc_cli.on(events.NewMessage(command="/url"))
def url_command(bot, accid, event):
    """Set or view the base web preview URL. Admin only."""
    msg = event.msg
    if not dc_helpers._is_dc_admin(bot, accid, msg.from_id):
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Only the bot administrator can use /url.")
        return

    payload = event.payload.strip() if event.payload else ""
    if not payload:
        raw_url = database.get_config("base_url") or os.getenv("BASE_URL") or ""
        current_url = raw_url.rstrip("/") if raw_url else "Not set"
        dc_helpers._send(bot, accid, msg.chat_id, f"🌐 Current base web URL: `{current_url}`\n\nTo set a new base URL, use:\n`/url https://channels.yourdomain.com`")
        return

    url = payload
    if not (url.startswith("http://") or url.startswith("https://")):
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Invalid URL format. Please start with `http://` or `https://`.")
        return

    url = url.rstrip("/")
    database.set_config("base_url", url)
    web.routes.invalidate_channel_cache()
    dc_helpers._send(bot, accid, msg.chat_id, f"✅ Base web URL has been set to `{url}`.")

@config.dc_cli.on(events.NewMessage(command="/welcome"))
def welcome_command(bot, accid, event):
    msg = event.msg
    if not dc_helpers._is_dc_admin(bot, accid, msg.from_id):
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Only the bot administrator can use this command.")
        return

    catalog_chat = database.get_catalog_chat_by_chat_id(msg.chat_id)
    if not catalog_chat:
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Please add this chat to the catalog first using /chatadd.")
        return

    payload = event.payload.strip() if event.payload else ""
    if not payload:
        status = "enabled" if catalog_chat.get('welcome_enabled') else "disabled"
        add_text = catalog_chat.get('welcome_text') or ""
        text_suffix = f"\nAdditional text: \"{add_text}\"" if add_text else ""
        dc_helpers._send(bot, accid, msg.chat_id, f"ℹ️ Welcome greeting for new members is {status}.{text_suffix}")
        return

    payload_lower = payload.lower()
    if payload_lower == "off":
        database.update_catalog_chat_welcome(msg.chat_id, 0, None)
        dc_helpers._send(bot, accid, msg.chat_id, "✅ Welcome greeting for new members has been disabled.")
    elif payload_lower == "on" or payload_lower.startswith("on "):
        welcome_text = None
        if payload_lower.startswith("on "):
            welcome_text = payload[3:].strip()
            
        database.update_catalog_chat_welcome(msg.chat_id, 1, welcome_text)
        
        preview_text = f" {welcome_text}" if welcome_text else ""
        dc_helpers._send(bot, accid, msg.chat_id, 
              f"✅ Welcome greeting for new members has been enabled!\n"
              f"Example: 👋🏻 🔴 **Name**, welcome to {catalog_chat['name']} group!{preview_text}")
    else:
        dc_helpers._send(bot, accid, msg.chat_id, 
              "/welcome on <additional text> — enable greeting with additional text\n"
              "/welcome off — disable greeting")
