/*
 * LDAP Formatter for Nextpad++ (macOS)
 *
 * Validates an LDAP search filter (RFC 4515) and rewrites the selection, or
 * the whole document when nothing is selected, as Pretty (indented, one
 * filter per line) or Compact (one line). Errors leave the text untouched;
 * a format is one undo step, and undo/redo bring back the selection of
 * that step.
 *
 * Port of ignaciojulio/npp-ldap-formatter v1.0.0 (MIT). The core
 * (include/, src/LdapParser.cpp, src/CoreBudget.cpp) is the upstream code,
 * unmodified. This file replaces the Windows plumbing: a 3.4 MB filter
 * formats in ~25 ms, so the work runs synchronously on the main thread and
 * the document cannot change underneath it (no worker thread, no
 * NPPM_ADDSCNMODIFIEDFLAGS). Only the published plugin interface is used;
 * no host changes.
 */

#include "NppPluginInterfaceMac.h"
#include "Scintilla.h"
#include "LdapParser.hpp"

#import <Cocoa/Cocoa.h>
#include <array>
#include <deque>
#include <memory>
#include <string>

#ifndef LDAPF_VERSION_STR
#define LDAPF_VERSION_STR "dev"
#endif

static const char *PLUGIN_NAME = "LDAP Formatter";
enum { kCmdPretty = 0, kCmdCompact, kCmdAbout, NB_FUNC };
static FuncItem funcItem[NB_FUNC];
NppData nppData;

// ── Editor access ───────────────────────────────────────────────────────

static intptr_t npp(uint32_t msg, uintptr_t w = 0, intptr_t l = 0)
{
    return nppData._sendMessage(nppData._nppHandle, msg, w, l);
}

static NppHandle curSci()
{
    int which = -1;
    npp(NPPM_GETCURRENTSCINTILLA, 0, (intptr_t)&which);
    if (which == -1) return 0;
    return (which == 1) ? nppData._scintillaSecondHandle : nppData._scintillaMainHandle;
}

static intptr_t sciOn(NppHandle h, uint32_t msg, uintptr_t w = 0, intptr_t l = 0)
{
    return h ? nppData._sendMessage(h, msg, w, l) : 0;
}

// ── Diagnostics (the upstream release-build texts, in English) ──────────

enum class Failure { Api, UnsupportedState, Encoding, InvalidUtf8, RawNul, Length };

static NSString *describeFailure(Failure f)
{
    switch (f) {
        case Failure::Api:
            return @"Could not access the editor. Select the filter again and retry.";
        case Failure::UnsupportedState:
            return @"The editor cannot be formatted in its current state. Use a single text selection, "
                   @"not a rectangular one, in an editable document with undo enabled.";
        case Failure::Encoding:
            return @"The document must use UTF-8. Convert its encoding to UTF-8 and retry.";
        case Failure::InvalidUtf8:
            return @"The text contains invalid UTF-8 characters. Fix the document's encoding and retry.";
        case Failure::RawNul:
            return @"The text contains an unsupported NUL character. Remove it before formatting.";
        case Failure::Length:
            return @"The selected text is too large. Select a smaller filter.";
    }
    return @"";
}

static NSString *describeCore(ldap::LdapErrorCode code)
{
    static const std::array<NSString *, 16> causes = {
        @"The text contains invalid UTF-8 characters. Fix the document's encoding and retry.",
        @"The LDAP filter is not valid. Check the expression, for example: (attribute=value).",
        @"The LDAP filter contains an invalid attribute. Check the name, for example: (cn=value).",
        @"The LDAP filter contains an invalid escape. Use a backslash followed by two hexadecimal digits.",
        @"The LDAP filter uses an unsupported expression. Check that it has the form (attribute=value).",
        @"The LDAP group is empty. Add a filter inside the parentheses.",
        @"The LDAP group has the wrong number of filters. Check the filters of the &, | and ! operators.",
        @"The LDAP filter has unbalanced parentheses. Check that every opening parenthesis is closed.",
        @"The LDAP filter is nested too deeply (more than 128 levels). Split or simplify the expression.",
        @"The text contains an unsupported NUL character. Remove it before formatting.",
        @"Not enough resources to format. Select a smaller filter and retry.",
        @"The LDAP filter could not be formatted. Try again; if it persists, restart Nextpad++.",
        @"The selected text is too large. Select a smaller filter.",
        @"The formatted result would be too large. Select a smaller filter.",
        @"Not enough memory to format. Select a smaller filter and retry.",
        @"Formatting was cancelled. Select the filter again and retry.",
    };
    const auto i = static_cast<size_t>(code);
    return i < causes.size() ? causes[i] : causes[11];
}

static void report(NSString *text)
{
    NSAlert *a = [[NSAlert alloc] init];
    a.alertStyle = NSAlertStyleCritical;
    a.messageText = @"LDAP Formatter";
    a.informativeText = text;
    [a runModal];
}

// ── Undo/redo selection restore (upstream: container undo token) ────────
// Each format adds a container action to its undo group. When Scintilla undoes
// or redoes it, the selection of that moment (before or after the format) is
// put back once the undo/redo has finished.

struct Record {
    int token;
    intptr_t doc;
    intptr_t beforeLength, beforeAnchor, beforeCaret;
    intptr_t afterLength, afterAnchor, afterCaret;
};
static std::deque<Record> gRecords;
static int gNextToken = 0x4C440000;   // "LD"; private to this plugin
static bool gApplying = false;

static void restoreSelection(int token, bool undo)
{
    for (const Record &r : gRecords) {
        if (r.token != token) continue;
        NppHandle h = curSci();
        if (!h || sciOn(h, SCI_GETDOCPOINTER) != r.doc) return;
        const intptr_t len = sciOn(h, SCI_GETLENGTH);
        const intptr_t wantLen = undo ? r.beforeLength : r.afterLength;
        const intptr_t a = undo ? r.beforeAnchor : r.afterAnchor;
        const intptr_t c = undo ? r.beforeCaret : r.afterCaret;
        if (len != wantLen || a > len || c > len) return;
        if (sciOn(h, SCI_GETSELECTIONS) != 1 || sciOn(h, SCI_GETSELECTIONMODE) != SC_SEL_STREAM) return;
        sciOn(h, SCI_SETSEL, (uintptr_t)a, c);
        return;
    }
}

// ── The command ─────────────────────────────────────────────────────────

static void format(ldap::OutputMode mode)
{
    NppHandle h = curSci();
    if (!h) { report(describeFailure(Failure::Api)); return; }

    const intptr_t length = sciOn(h, SCI_GETLENGTH);
    const intptr_t anchor = sciOn(h, SCI_GETANCHOR);
    const intptr_t caret = sciOn(h, SCI_GETCURRENTPOS);
    const bool selected = anchor != caret;
    const intptr_t begin = selected ? std::min(anchor, caret) : 0;
    const intptr_t end = selected ? std::max(anchor, caret) : length;

    if (sciOn(h, SCI_GETREADONLY) != 0 || sciOn(h, SCI_GETUNDOCOLLECTION) != 1 ||
        sciOn(h, SCI_GETSELECTIONS) != 1 || sciOn(h, SCI_GETSELECTIONMODE) != SC_SEL_STREAM ||
        sciOn(h, SCI_GETSELECTIONNANCHORVIRTUALSPACE, 0) != 0 ||
        sciOn(h, SCI_GETSELECTIONNCARETVIRTUALSPACE, 0) != 0 ||
        sciOn(h, SCI_GETUNDOSEQUENCE) != 0) {
        report(describeFailure(Failure::UnsupportedState));
        return;
    }
    if (sciOn(h, SCI_GETCODEPAGE) != SC_CP_UTF8) { report(describeFailure(Failure::Encoding)); return; }
    if ((size_t)(end - begin) > ldap::MaxInputBytes) { report(describeFailure(Failure::Length)); return; }

    std::string input((size_t)(end - begin) + 1, '\0');
    Sci_TextRangeFull tr;
    tr.chrg.cpMin = begin;
    tr.chrg.cpMax = end;
    tr.lpstrText = input.data();
    if (sciOn(h, SCI_GETTEXTRANGEFULL, 0, (intptr_t)&tr) != end - begin) { report(describeFailure(Failure::Api)); return; }
    input.resize((size_t)(end - begin));
    if (ldap::validateUtf8Bytes(input)) { report(describeFailure(Failure::InvalidUtf8)); return; }
    if (input.find('\0') != std::string::npos) { report(describeFailure(Failure::RawNul)); return; }

    ldap::FormatOptions options{};
    options.mode = mode;
    const intptr_t eol = sciOn(h, SCI_GETEOLMODE);
    options.eol = eol == SC_EOL_LF ? ldap::Eol::Lf : eol == SC_EOL_CR ? ldap::Eol::Cr : ldap::Eol::CrLf;
    options.budget = std::make_shared<ldap::CoreBudget>();
    ldap::FormatResult result = ldap::formatFilter(input, options);
    if (!result.ok()) { report(describeCore(result.error->code)); return; }
    const std::string_view output = result.textView();
    if (output == input) return;   // already in this shape: nothing to do

    // One undo group: a container token (for selection restore), then the replace.
    const int token = ++gNextToken;
    const intptr_t postEnd = begin + (intptr_t)output.size();
    const bool reverse = selected && anchor > caret;
    std::string terminated(output);
    gApplying = true;
    sciOn(h, SCI_BEGINUNDOACTION);
    sciOn(h, SCI_ADDUNDOACTION, (uintptr_t)token, UNDO_NONE);
    sciOn(h, SCI_SETSEL, (uintptr_t)begin, end);
    sciOn(h, SCI_REPLACESEL, 0, (intptr_t)terminated.c_str());
    sciOn(h, SCI_SETSEL, (uintptr_t)(reverse ? postEnd : begin), reverse ? begin : postEnd);
    sciOn(h, SCI_ENDUNDOACTION);
    gApplying = false;

    gRecords.push_back({token, sciOn(h, SCI_GETDOCPOINTER), length, anchor, caret,
                        sciOn(h, SCI_GETLENGTH), sciOn(h, SCI_GETANCHOR), sciOn(h, SCI_GETCURRENTPOS)});
    while (gRecords.size() > 64) gRecords.pop_front();
}

static void pretty() { format(ldap::OutputMode::Pretty); }
static void compact() { format(ldap::OutputMode::Compact); }

static void about()
{
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"LDAP Formatter";
    a.informativeText =
        @"Validates LDAP search filters (RFC 4515) and formats them as readable multi-line "
        @"expressions (Pretty) or a single line (Compact).\n\n"
        @"Formats the selection, or the whole document when nothing is selected. Errors leave "
        @"the text untouched; one Cmd+Z undoes a format. No server is contacted.\n\n"
        @"ver. " LDAPF_VERSION_STR "\n"
        @"By Ignacio Julio (MIT), github.com/ignaciojulio/npp-ldap-formatter. "
        @"macOS port for Nextpad++.";
    [a runModal];
}

// ── Exports ─────────────────────────────────────────────────────────────

static void setItem(int i, const char *name, PFUNCPLUGINCMD fn)
{
    strlcpy(funcItem[i]._itemName, name, NPP_MENU_ITEM_SIZE);
    funcItem[i]._pFunc = fn;
    funcItem[i]._init2Check = false;
    funcItem[i]._pShKey = nullptr;   // no default shortcuts, as upstream
}

extern "C" NPP_EXPORT void setInfo(NppData data)
{
    nppData = data;
    setItem(kCmdPretty, "Format LDAP (Pretty)", pretty);
    setItem(kCmdCompact, "Format LDAP (Compact)", compact);
    setItem(kCmdAbout, "About LDAP Formatter", about);
}

extern "C" NPP_EXPORT const char *getName() { return PLUGIN_NAME; }

extern "C" NPP_EXPORT FuncItem *getFuncsArray(int *nbF)
{
    *nbF = NB_FUNC;
    return funcItem;
}

extern "C" NPP_EXPORT void beNotified(SCNotification *n)
{
    if (n->nmhdr.code != SCN_MODIFIED || gApplying) return;
    const int flags = n->modificationType;
    if (!(flags & SC_MOD_CONTAINER) || !(flags & (SC_PERFORMED_UNDO | SC_PERFORMED_REDO))) return;
    const int token = (int)n->token;
    const bool undo = (flags & SC_PERFORMED_UNDO) != 0;
    // Runs after the whole undo/redo step has been applied.
    dispatch_async(dispatch_get_main_queue(), ^{ restoreSelection(token, undo); });
}

extern "C" NPP_EXPORT intptr_t messageProc(uint32_t, uintptr_t, intptr_t) { return 1; }
