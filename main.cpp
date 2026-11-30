/*
 * CS2 External ESP  —  wqlete edition
 * Referans: cs2-external-esp (stride=0x70, offsets doğrulanmış)
 * VAC-safe: OpenProcess + ReadProcessMemory only.
 * CS2: Borderless Window modu gerekli.
 *
 * INSERT = menü aç/kapat    END = çıkış
 *
 * Build: build.bat
 */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dwmapi.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cmath>
#include <vector>
#include <string>
#include <atomic>
#include <mutex>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "msimg32.lib")

using u8   = uint8_t;
using u32  = uint32_t;
using u64  = uint64_t;
using i32  = int32_t;
using uptr = uintptr_t;

struct Vec3 { float x, y, z; };
struct Vec2 { float x, y; };

// ─── scanned globals ──────────────────────────────────────────────────────────
static uptr G_EL = 0;   // entityList  (address of ptr in .data)
static uptr G_LC = 0;   // localPlayerController (address of ptr)
static uptr G_VM = 0;   // viewMatrix  (direct address)
static bool G_ok = false;

// ─── offsets (from cs2-external-esp / cs2-dumper, verified) ──────────────────
namespace off {
    // controller
    constexpr uptr m_hPawn                  = 0x6BC;
    constexpr uptr m_bIsLocalPlayerController = 0x790;
    constexpr uptr m_iszPlayerName          = 0x6FC;
    constexpr uptr m_steamID                = 0x788;
    constexpr uptr m_iPing                  = 0x838;
    // pawn
    constexpr uptr m_iHealth                = 0x34C;
    constexpr uptr m_iTeamNum               = 0x3E7;
    constexpr uptr m_vOldOrigin             = 0x14A4;
    constexpr uptr m_pGameSceneNode         = 0x330;
    constexpr uptr m_bIsScoped              = 0x1EA0;
    constexpr uptr m_ArmorValue             = 0x1ED0;
    // scene node
    constexpr uptr m_vecAbsOrigin           = 0xC8;
    constexpr uptr m_modelState             = 0x140;
    constexpr uptr bone_array_off           = 0x80;   // m_modelState + 0x80 = bone ptr
    // entity list stride — CRITICAL: ref project uses 0x70, NOT 0x78
    constexpr uptr CTRL_STRIDE              = 0x70;
    constexpr uptr PAWN_STRIDE              = 0x70;
}

// ─── config ──────────────────────────────────────────────────────────────────
namespace cfg {
    bool esp_on        = true;
    bool show_enemies  = true;
    bool show_team     = false;
    bool show_box      = true;
    bool show_glow     = true;
    bool show_skeleton = true;
    bool show_health   = true;
    bool show_name     = true;
    bool show_distance = false;
    int  MAX_PLAYERS   = 64;
    int  FRAME_MS      = 8;
}

// ─── globals ─────────────────────────────────────────────────────────────────
static HANDLE g_proc    = nullptr;
static HWND   g_overlay = nullptr;
static std::atomic<int>  g_sw{1920}, g_sh{1080};
static uptr   g_client  = 0;

// ─── RPM ─────────────────────────────────────────────────────────────────────
template<typename T>
static inline bool rpm(uptr a, T& o) {
    return ReadProcessMemory(g_proc, (LPCVOID)a, &o, sizeof(T), nullptr);
}
static inline bool rpmbuf(uptr a, void* b, SIZE_T s) {
    SIZE_T r = 0;
    return ReadProcessMemory(g_proc, (LPCVOID)a, b, s, &r) && r == s;
}

// ─── pattern scanner ─────────────────────────────────────────────────────────
static uptr sigscan(const u8* m, SIZE_T n, uptr base, const char* pat, const char* mask) {
    size_t plen = strlen(mask);
    for (SIZE_T i = 0; i + plen <= n; ++i) {
        bool ok = true;
        for (size_t j = 0; j < plen; ++j)
            if (mask[j] == 'x' && m[i+j] != (u8)pat[j]) { ok = false; break; }
        if (ok) return base + i;
    }
    return 0;
}
static uptr rip_res(uptr hit, int imm, int isz) {
    i32 d = 0; rpm(hit + imm, d); return hit + isz + d;
}

// ─── signatures (from cs2-external-esp Offsets.hpp) ─────────────────────────
// entityList       "48 89 0D ?? ?? ?? ?? E9 ?? ?? ?? ?? CC"
// localPlayerCtrl  "48 8B 05 ?? ?? ?? ?? 41 89 BE"
// viewMatrix       "48 8D 0D ?? ?? ?? ?? 48 C1 E0 06"
static void do_scan(const u8* mem, SIZE_T sz) {
    struct S { const char* n, *p, *m; int i, s; uptr* o; };

    // entityList — multiple pattern attempts
    static S el[] = {
        {"EL_ref","\x48\x89\x0D\x00\x00\x00\x00\xE9\x00\x00\x00\x00\xCC","xxx????x????x",3,7,&G_EL},
        {"EL_0",  "\x48\x8B\x0D\x00\x00\x00\x00\x48\x89\x35\x00\x00\x00\x00","xxx????xxx????",3,7,&G_EL},
        {"EL_1",  "\x48\x8B\x0D\x00\x00\x00\x00\x48\x8B\xF1",               "xxx????xxx",   3,7,&G_EL},
        {"EL_2",  "\x48\x8B\x1D\x00\x00\x00\x00\x48\x85\xDB\x74",           "xxx????xxxx",  3,7,&G_EL},
        {"EL_3",  "\x48\x8B\x1D\x00\x00\x00\x00\x48\x8B\xCB",               "xxx????xxx",   3,7,&G_EL},
        {"EL_4",  "\x4C\x8B\x0D\x00\x00\x00\x00\x4C\x8B\xD0",               "xxx????xxx",   3,7,&G_EL},
        {"EL_5",  "\x4C\x8B\x0D\x00\x00\x00\x00\x44\x8B\xC7",               "xxx????xxx",   3,7,&G_EL},
        {"EL_6",  "\x48\x8B\x0D\x00\x00\x00\x00\xFF\x50\x28",               "xxx????xxx",   3,7,&G_EL},
    };
    for (auto& s : el) {
        if (G_EL) break;
        uptr h = sigscan(mem, sz, g_client, s.p, s.m);
        if (h) G_EL = rip_res(h, s.i, s.s);
    }

    // localPlayerController
    static S lc[] = {
        {"LC_ref","\x48\x8B\x05\x00\x00\x00\x00\x41\x89\xBE","xxx????xxx",3,7,&G_LC},
        {"LC_0",  "\x48\x8B\x05\x00\x00\x00\x00\x48\x85\xC0\x74\x00\x48\x8B\x88","xxx????xxxx?xxx",3,7,&G_LC},
        {"LC_1",  "\x48\x8B\x05\x00\x00\x00\x00\x48\x85\xC0\x0F\x84","xxx????xxxxx",3,7,&G_LC},
    };
    for (auto& s : lc) {
        if (G_LC) break;
        uptr h = sigscan(mem, sz, g_client, s.p, s.m);
        if (h) G_LC = rip_res(h, s.i, s.s);
    }

    // viewMatrix
    static S vm[] = {
        {"VM_ref","\x48\x8D\x0D\x00\x00\x00\x00\x48\xC1\xE0\x06","xxx????xxxx",3,7,&G_VM},
        {"VM_1",  "\x0F\x10\x05\x00\x00\x00\x00\x0F\x10\x4D",    "xxx????xxx", 3,7,&G_VM},
        {"VM_2",  "\x48\x8D\x05\x00\x00\x00\x00\x48\x89\x45",    "xxx????xxx", 3,7,&G_VM},
    };
    for (auto& s : vm) {
        if (G_VM) break;
        uptr h = sigscan(mem, sz, g_client, s.p, s.m);
        if (h) G_VM = rip_res(h, s.i, s.s);
    }

    G_ok = G_EL && G_LC && G_VM;
}

// ─── process / module ─────────────────────────────────────────────────────────
static DWORD find_pid(const wchar_t* n) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{ sizeof(pe) }; DWORD pid = 0;
    if (Process32FirstW(s, &pe))
        do { if (!_wcsicmp(pe.szExeFile, n)) { pid = pe.th32ProcessID; break; } }
        while (Process32NextW(s, &pe));
    CloseHandle(s); return pid;
}
static uptr find_mod(DWORD pid, const wchar_t* n, SIZE_T* sz = nullptr) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    MODULEENTRY32W me{ sizeof(me) }; uptr base = 0;
    if (Module32FirstW(s, &me))
        do {
            if (!_wcsicmp(me.szModule, n)) {
                base = (uptr)me.modBaseAddr;
                if (sz) *sz = me.modBaseSize;
                break;
            }
        } while (Module32NextW(s, &me));
    CloseHandle(s); return base;
}

// ─── w2s (Source 2, row-major 4×4) ───────────────────────────────────────────
static bool w2s(const float m[16], const Vec3& p, Vec2& o, int sw, int sh) {
    float w = m[12]*p.x + m[13]*p.y + m[14]*p.z + m[15];
    if (w < 0.001f) return false;
    o.x = sw * 0.5f * (1.f + (m[0]*p.x + m[1]*p.y + m[2]*p.z + m[3]) / w);
    o.y = sh * 0.5f * (1.f - (m[4]*p.x + m[5]*p.y + m[6]*p.z + m[7]) / w);
    return true;
}

// ─── entity reading (stride=0x70, from cs2-external-esp Player.cpp) ──────────
struct Player {
    Vec3 feet, head;
    Vec3 bones[30];
    int  bone_count;
    int  hp, team, armor;
    bool alive, is_local, scoped;
    char name[128];
    float dist; // from local
};

static uptr get_ctrl(uptr list_entry, int idx) {
    // ref: list_entry + (index+1) * 0x70
    uptr ctrl = 0;
    rpm(list_entry + (uptr)(idx + 1) * off::CTRL_STRIDE, ctrl);
    return ctrl;
}

static uptr get_pawn_from_handle(uptr entity_list, u32 handle) {
    if (!handle || handle == 0xFFFFFFFF) return 0;
    uptr list_entry2 = 0;
    rpm(entity_list + 0x10 + 0x8 * ((handle & 0x7FFF) >> 9), list_entry2);
    if (!list_entry2) return 0;
    uptr pawn = 0;
    rpm(list_entry2 + off::PAWN_STRIDE * (handle & 0x1FF), pawn);
    return pawn;
}

static bool read_player(uptr entity_list, uptr list_entry, int idx, Player& p) {
    uptr ctrl = get_ctrl(list_entry, idx);
    if (!ctrl) return false;

    // local?
    bool is_local = false;
    rpm(ctrl + off::m_bIsLocalPlayerController, is_local);

    // pawn handle
    u32 pawn_handle = 0;
    if (!rpm(ctrl + off::m_hPawn, pawn_handle)) return false;

    uptr pawn = get_pawn_from_handle(entity_list, pawn_handle);
    if (!pawn) return false;

    int hp = 0;
    rpm(pawn + off::m_iHealth, hp);
    if (hp <= 0) return false;

    u8 team = 0;
    rpm(pawn + off::m_iTeamNum, team);
    if (team < 2 || team > 3) return false;

    Vec3 origin{};
    rpm(pawn + off::m_vOldOrigin, origin);
    if (origin.x == 0.f && origin.y == 0.f && origin.z == 0.f) return false;

    p.hp        = hp;
    p.team      = (int)team;
    p.alive     = true;
    p.is_local  = is_local;
    p.feet      = origin;
    p.head      = { origin.x, origin.y, origin.z + 65.f };
    p.bone_count = 0;

    // name
    rpmbuf(ctrl + off::m_iszPlayerName, p.name, sizeof(p.name) - 1);
    p.name[127] = 0;

    // armor
    rpm(pawn + off::m_ArmorValue, p.armor);

    // scoped
    rpm(pawn + off::m_bIsScoped, p.scoped);

    // bones (optional — skip if fails, box still draws)
    uptr scene = 0;
    if (rpm(pawn + off::m_pGameSceneNode, scene) && scene) {
        uptr bone_arr = 0;
        if (rpm(scene + off::m_modelState + off::bone_array_off, bone_arr) && bone_arr) {
            struct BoneData { Vec3 pos; float pad[5]; };
            BoneData raw[30]{};
            if (rpmbuf(bone_arr, raw, sizeof(raw))) {
                p.bone_count = 30;
                for (int i = 0; i < 30; ++i) p.bones[i] = raw[i].pos;
                // use head bone as top of box
                if (p.bones[6].x != 0.f) p.head = p.bones[6];
            }
        }
    }

    return true;
}

// ─── shared state ─────────────────────────────────────────────────────────────
struct Frame {
    float vm[16];
    std::vector<Player> players;
    Vec3 local_pos;
    int  local_team;
};
static std::mutex g_mtx;
static Frame      g_frame;
static char       g_dbg[256] = "scanning...";

// ─── reader thread ────────────────────────────────────────────────────────────
static DWORD WINAPI reader_thread(LPVOID) {
    while (true) {
        if (!G_ok) { Sleep(50); continue; }

        // view matrix
        float vm[16]{};
        rpmbuf(G_VM, vm, sizeof(vm));

        // entity list pointer
        uptr entity_list = 0;
        rpm(G_EL, entity_list);

        // list_entry (first chunk base)
        uptr list_entry = 0;
        if (entity_list) rpm(entity_list + 0x10, list_entry);

        // local controller
        uptr local_ctrl = 0;
        rpm(G_LC, local_ctrl);
        int local_team = -1;
        Vec3 local_pos{};

        std::vector<Player> players;
        players.reserve(64);

        if (entity_list && list_entry) {
            for (int i = 0; i < cfg::MAX_PLAYERS; ++i) {
                Player p{};
                if (!read_player(entity_list, list_entry, i, p)) continue;
                if (p.is_local) {
                    local_team = p.team;
                    local_pos  = p.feet;
                }
                players.push_back(p);
            }
        }

        // calc distances
        for (auto& p : players) {
            float dx = p.feet.x - local_pos.x;
            float dy = p.feet.y - local_pos.y;
            float dz = p.feet.z - local_pos.z;
            p.dist = sqrtf(dx*dx + dy*dy + dz*dz) * 0.0254f; // hammer→meters
        }

        sprintf(g_dbg, "EL:%llX list:%llX lc:%llX players:%d lt:%d",
            (unsigned long long)G_EL, (unsigned long long)entity_list,
            (unsigned long long)local_ctrl, (int)players.size(), local_team);

        {
            std::lock_guard<std::mutex> lk(g_mtx);
            memcpy(g_frame.vm, vm, sizeof(vm));
            g_frame.players    = std::move(players);
            g_frame.local_team = local_team;
            g_frame.local_pos  = local_pos;
        }
        Sleep(cfg::FRAME_MS);
    }
    return 0;
}

// ─── GDI resources (persistent) ───────────────────────────────────────────────
static HDC     g_hdc_scr  = nullptr;
static HDC     g_hdc_back = nullptr;
static HBITMAP g_hbm      = nullptr;
static int     g_bw = 0, g_bh = 0;

// ── bir kez oluşturulan GDI nesneleri (her frame yaratıp silmek yerine) ───────
static HFONT   g_fnt_esp  = nullptr;
static HPEN    g_pen_outl = nullptr;   // 3px siyah outline
static HPEN    g_pen_red1 = nullptr;   // 1px düşman kırmızı
static HPEN    g_pen_grn1 = nullptr;   // 1px takım yeşil
static HDC     g_gdc_r    = nullptr;   // 1×1 kırmızı glow kaynağı
static HDC     g_gdc_g    = nullptr;   // 1×1 yeşil glow kaynağı
static HBITMAP g_gbm_r    = nullptr, g_gbm_g = nullptr;

static void init_gdi_cache() {
    if (g_fnt_esp) return;  // zaten hazır
    g_fnt_esp  = CreateFontW(13,0,0,0,FW_BOLD,0,0,0,DEFAULT_CHARSET,0,0,
                    CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_MODERN,L"Consolas");
    g_pen_outl = CreatePen(PS_SOLID, 3, RGB(1,1,1));      // siyahımsı outline
    g_pen_red1 = CreatePen(PS_SOLID, 1, RGB(220,30,30));
    g_pen_grn1 = CreatePen(PS_SOLID, 1, RGB(30,200,80));
    // 1×1 glow kaynak DC'leri (AlphaBlend ile player box'a stretch edilir)
    g_gdc_r = CreateCompatibleDC(g_hdc_back);
    g_gbm_r = CreateCompatibleBitmap(g_hdc_back, 1, 1);
    SelectObject(g_gdc_r, g_gbm_r);
    { HBRUSH b=CreateSolidBrush(RGB(220,30,30)); RECT r={0,0,1,1}; FillRect(g_gdc_r,&r,b); DeleteObject(b); }
    g_gdc_g = CreateCompatibleDC(g_hdc_back);
    g_gbm_g = CreateCompatibleBitmap(g_hdc_back, 1, 1);
    SelectObject(g_gdc_g, g_gbm_g);
    { HBRUSH b=CreateSolidBrush(RGB(30,200,80)); RECT r={0,0,1,1}; FillRect(g_gdc_g,&r,b); DeleteObject(b); }
}

static void ensure_buf(int w, int h) {
    if (w == g_bw && h == g_bh) return;
    if (g_hbm)      { DeleteObject(g_hbm); g_hbm = nullptr; }
    if (g_hdc_back) { DeleteDC(g_hdc_back); g_hdc_back = nullptr; }
    if (g_hdc_scr)  { ReleaseDC(g_overlay, g_hdc_scr); g_hdc_scr = nullptr; }
    g_hdc_scr  = GetDC(g_overlay);
    g_hdc_back = CreateCompatibleDC(g_hdc_scr);
    g_hbm      = CreateCompatibleBitmap(g_hdc_scr, w, h);
    SelectObject(g_hdc_back, g_hbm);
    g_bw = w; g_bh = h;
    init_gdi_cache();
}

static void draw_text(HDC dc, int x, int y, const char* s, COLORREF c) {
    SetTextColor(dc, RGB(0,0,0));
    TextOutA(dc, x+1, y+1, s, (int)strlen(s));
    SetTextColor(dc, c);
    TextOutA(dc, x, y, s, (int)strlen(s));
}

// ─── menü ─────────────────────────────────────────────────────────────────────
static bool g_menu_open = false;

// tıklama alanı kaydı
struct HitRect { int x1,y1,x2,y2; bool* val; };
static HitRect g_hits[24];
static int     g_hit_n = 0;

// pill toggle çizici
static void draw_toggle(HDC dc, int px, int py, bool on) {
    COLORREF acc = on ? RGB(215,30,30) : RGB(42,42,52);
    HBRUSH pb = CreateSolidBrush(acc);
    HPEN   pp = CreatePen(PS_SOLID,1, on ? RGB(235,55,55) : RGB(60,60,72));
    SelectObject(dc,pb); SelectObject(dc,pp);
    RoundRect(dc, px, py, px+38, py+18, 18, 18);
    DeleteObject(pb); DeleteObject(pp);
    // yuvarlak top (beyaz nokta)
    int kx = on ? px+24 : px+2;
    HBRUSH kb = CreateSolidBrush(RGB(238,238,245));
    HPEN   kp = CreatePen(PS_SOLID,1,RGB(200,200,210));
    SelectObject(dc,kb); SelectObject(dc,kp);
    Ellipse(dc, kx, py+2, kx+14, py+16);
    DeleteObject(kb); DeleteObject(kp);
}

// menü öğe listesi
struct MenuItem { const char* label; bool* val; bool is_section; };
static MenuItem g_items[] = {
    // section başlıkları, val=nullptr
    { "GORSEL",        nullptr,                true  },
    { "ESP",           &cfg::esp_on,           false },
    { "Kutu",          &cfg::show_box,         false },
    { "Glow",          &cfg::show_glow,        false },
    { "Iskelet",       &cfg::show_skeleton,    false },
    { "BILGI",         nullptr,                true  },
    { "Isim",          &cfg::show_name,        false },
    { "Can Bari",      &cfg::show_health,      false },
    { "Uzaklik",       &cfg::show_distance,    false },
    { "HEDEF",         nullptr,                true  },
    { "Dusmanlar",     &cfg::show_enemies,     false },
    { "Takim",         &cfg::show_team,        false },
};
static const int G_ITEM_N = (int)(sizeof(g_items)/sizeof(g_items[0]));

static void draw_menu(HDC dc, int /*sw*/, int /*sh*/) {
    if (!g_menu_open) return;
    g_hit_n = 0;
    SetBkMode(dc, TRANSPARENT);

    const int MX = 20, MY = 50, MW = 248;
    // yükseklik hesapla
    int MH = 48 + 24;
    for (int i = 0; i < G_ITEM_N; i++)
        MH += g_items[i].is_section ? 28 : 29;

    // ── arka plan ──────────────────────────────────────────────────
    { HBRUSH b = CreateSolidBrush(RGB(13,13,19));
      RECT r = {MX,MY,MX+MW,MY+MH}; FillRect(dc,&r,b); DeleteObject(b); }

    // sol kırmızı aksan şeridi
    { HBRUSH b = CreateSolidBrush(RGB(215,30,30));
      RECT r = {MX,MY,MX+3,MY+MH}; FillRect(dc,&r,b); DeleteObject(b); }

    // başlık bölgesi (hafif farklı ton)
    { HBRUSH b = CreateSolidBrush(RGB(18,18,26));
      RECT r = {MX+3,MY,MX+MW,MY+44}; FillRect(dc,&r,b); DeleteObject(b); }

    // dış kenarlık
    { HPEN p = CreatePen(PS_SOLID,1,RGB(34,34,46));
      SelectObject(dc,p); SelectObject(dc,GetStockObject(NULL_BRUSH));
      Rectangle(dc,MX,MY,MX+MW,MY+MH); DeleteObject(p); }

    // başlık ayırıcı çizgi
    { HPEN p = CreatePen(PS_SOLID,1,RGB(30,30,42));
      SelectObject(dc,p);
      MoveToEx(dc,MX+3,MY+44,nullptr); LineTo(dc,MX+MW,MY+44);
      DeleteObject(p); }

    // fontlar
    HFONT fBig  = CreateFontW(17,0,0,0,FW_BOLD,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_MODERN,L"Segoe UI");
    HFONT fSub  = CreateFontW(11,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_MODERN,L"Segoe UI");
    HFONT fSec  = CreateFontW(10,0,0,0,FW_BOLD,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_MODERN,L"Segoe UI");
    HFONT fItem = CreateFontW(13,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_MODERN,L"Segoe UI");

    // başlık: "wqlete"
    SelectObject(dc, fBig);
    SetTextColor(dc, RGB(215,30,30));
    TextOutA(dc, MX+12, MY+7, "wqlete", 6);

    // alt başlık
    SelectObject(dc, fSub);
    SetTextColor(dc, RGB(72,72,95));
    TextOutA(dc, MX+12, MY+27, "External ESP  v1.0", 18);

    // öğeleri çiz
    int cy = MY + 50;
    for (int i = 0; i < G_ITEM_N; i++) {
        auto& it = g_items[i];
        if (it.is_section) {
            // bölümler arası ince çizgi (ilk bölümde yok)
            if (i > 0) {
                HPEN p = CreatePen(PS_SOLID,1,RGB(26,26,38));
                SelectObject(dc,p);
                MoveToEx(dc,MX+12,cy+3,nullptr); LineTo(dc,MX+MW-10,cy+3);
                DeleteObject(p);
                cy += 10;
            }
            SelectObject(dc, fSec);
            SetTextColor(dc, RGB(68,68,90));
            TextOutA(dc, MX+14, cy, it.label, (int)strlen(it.label));
            cy += 18;
        } else {
            bool on = it.val && *it.val;
            // aktif satır hafif arka plan
            if (on) {
                HBRUSH b = CreateSolidBrush(RGB(24,13,13));
                RECT r = {MX+3,cy,MX+MW,cy+28}; FillRect(dc,&r,b); DeleteObject(b);
            }
            // öğe adı
            SelectObject(dc, fItem);
            SetTextColor(dc, on ? RGB(232,232,238) : RGB(82,82,106));
            TextOutA(dc, MX+16, cy+7, it.label, (int)strlen(it.label));
            // pill toggle (sağ tarafa hizalı)
            draw_toggle(dc, MX+MW-54, cy+5, on);
            // tıklama alanı kaydet
            if (g_hit_n < 24 && it.val)
                g_hits[g_hit_n++] = {MX+3, cy, MX+MW, cy+28, it.val};
            cy += 29;
        }
    }

    // alt bilgi notu
    SelectObject(dc, fSub);
    SetTextColor(dc, RGB(45,45,60));
    TextOutA(dc, MX+12, MY+MH-16, "END = Cikis", 11);

    DeleteObject(fBig); DeleteObject(fSub); DeleteObject(fSec); DeleteObject(fItem);
}

static void handle_menu_click(int cx, int cy) {
    if (!g_menu_open) return;
    for (int i = 0; i < g_hit_n; i++) {
        HitRect& h = g_hits[i];
        if (cx >= h.x1 && cx < h.x2 && cy >= h.y1 && cy < h.y2)
            *h.val = !*h.val;
    }
}

// ─── bone connections (from cs2-external-esp) ─────────────────────────────────
static const int bone_connect[][2] = {
    {6,5},{5,4},{4,3},{3,2},{2,1},   // spine
    {3,8},{8,9},{9,10},              // right arm
    {3,13},{13,14},{14,15},          // left arm
    {0,22},{22,23},{23,24},          // right leg
    {0,25},{25,26},{26,27},          // left leg
};

// ─── render ───────────────────────────────────────────────────────────────────
static void render() {
    int sw = g_sw.load(), sh = g_sh.load();
    ensure_buf(sw, sh);

    RECT full{0,0,sw,sh};
    HBRUSH clr = CreateSolidBrush(RGB(0,0,0));
    FillRect(g_hdc_back, &full, clr); DeleteObject(clr);
    SelectObject(g_hdc_back, GetStockObject(NULL_BRUSH));

    // font (cached, bir kez oluşturuldu)
    SelectObject(g_hdc_back, g_fnt_esp);
    SetBkMode(g_hdc_back, TRANSPARENT);

    Frame fd;
    { std::lock_guard<std::mutex> lk(g_mtx); fd = g_frame; }

    if (cfg::esp_on && G_ok) {
        for (auto& p : fd.players) {
            if (!p.alive) continue;
            if (p.is_local) continue;

            bool enemy = (p.team != fd.local_team);
            if (!cfg::show_enemies && enemy)  continue;
            if (!cfg::show_team   && !enemy)  continue;

            // box
            Vec2 foot, head;
            if (!w2s(fd.vm, p.feet, foot, sw, sh)) continue;
            if (!w2s(fd.vm, p.head, head, sw, sh)) continue;

            float h = foot.y - head.y;
            if (h < 3.f || h > sh * 1.5f) continue;
            float bw = h / 2.0f;  // wider box

            int x1 = (int)(foot.x - bw * .5f);
            int y1 = (int)head.y;
            int x2 = (int)(foot.x + bw * .5f);
            int y2 = (int)foot.y;

            COLORREF col = enemy ? RGB(220, 30, 30) : RGB(30, 200, 80);

            // ── GLOW: oyuncunun iskelet hatları üzerinde çok katmanlı parıltı ─
            // kalın karanlık → ince parlak → overlay duvarın önünde = wallhack glow
            if (cfg::show_glow) {
                struct GPass { int w; float br; };
                static const GPass passes[] = {{7,0.18f},{4,0.48f},{2,1.00f}};
                BYTE rc=GetRValue(col), gc=GetGValue(col), bc=GetBValue(col);

                if (p.bone_count >= 10) {
                    // iskelet kemikleri üzerinden 3 geçiş
                    for (auto& gp : passes) {
                        HPEN gpen = CreatePen(PS_SOLID, gp.w, RGB(
                            (BYTE)std::min(255,(int)(rc*gp.br)),
                            (BYTE)std::min(255,(int)(gc*gp.br)),
                            (BYTE)std::min(255,(int)(bc*gp.br))));
                        SelectObject(g_hdc_back, gpen);
                        for (auto& bconn : bone_connect) {
                            int a=bconn[0], bv=bconn[1];
                            if (a>=p.bone_count||bv>=p.bone_count) continue;
                            Vec2 sa2,sb2;
                            if (!w2s(fd.vm,p.bones[a],sa2,sw,sh)) continue;
                            if (!w2s(fd.vm,p.bones[bv],sb2,sw,sh)) continue;
                            MoveToEx(g_hdc_back,(int)sa2.x,(int)sa2.y,nullptr);
                            LineTo(g_hdc_back,(int)sb2.x,(int)sb2.y);
                        }
                        DeleteObject(gpen);
                    }
                } else {
                    // kemik yoksa: baş→ayak kalın dikey ışık çizgisi
                    Vec2 gfs,ghs;
                    if (w2s(fd.vm,p.feet,gfs,sw,sh)&&w2s(fd.vm,p.head,ghs,sw,sh)){
                        for (auto& gp : passes) {
                            HPEN gpen = CreatePen(PS_SOLID, gp.w, RGB(
                                (BYTE)std::min(255,(int)(rc*gp.br)),
                                (BYTE)std::min(255,(int)(gc*gp.br)),
                                (BYTE)std::min(255,(int)(bc*gp.br))));
                            SelectObject(g_hdc_back,gpen);
                            MoveToEx(g_hdc_back,(int)gfs.x,(int)gfs.y,nullptr);
                            LineTo(g_hdc_back,(int)ghs.x,(int)ghs.y);
                            DeleteObject(gpen);
                        }
                    }
                }
            }

            if (cfg::show_box) {
                SelectObject(g_hdc_back, GetStockObject(NULL_BRUSH));
                // outline (cached pen, 0 allocation)
                SelectObject(g_hdc_back, g_pen_outl);
                Rectangle(g_hdc_back, x1-1, y1-1, x2+1, y2+1);
                // box
                SelectObject(g_hdc_back, enemy ? g_pen_red1 : g_pen_grn1);
                Rectangle(g_hdc_back, x1, y1, x2, y2);
            }

            if (cfg::show_health) {
                int bar_x  = x1 - 5;
                int bar_h  = (int)(h * p.hp / 100.f);
                int r = (int)(255.f * (1.f - p.hp / 100.f));
                int g = (int)(255.f * (p.hp / 100.f));
                HPEN hbg = CreatePen(PS_SOLID, 3, RGB(0,0,0));
                HPEN hfg = CreatePen(PS_SOLID, 2, RGB(r, g, 0));
                SelectObject(g_hdc_back, hbg);
                MoveToEx(g_hdc_back, bar_x, y1, nullptr); LineTo(g_hdc_back, bar_x, y2);
                SelectObject(g_hdc_back, hfg);
                MoveToEx(g_hdc_back, bar_x, y2, nullptr); LineTo(g_hdc_back, bar_x, y2-bar_h);
                DeleteObject(hbg); DeleteObject(hfg);
            }

            if (cfg::show_skeleton && p.bone_count >= 28) {
                SelectObject(g_hdc_back, enemy ? g_pen_red1 : g_pen_grn1);
                for (auto& bc : bone_connect) {
                    int a = bc[0], b = bc[1];
                    if (a >= p.bone_count || b >= p.bone_count) continue;
                    Vec2 sa, sb;
                    if (!w2s(fd.vm, p.bones[a], sa, sw, sh)) continue;
                    if (!w2s(fd.vm, p.bones[b], sb, sw, sh)) continue;
                    MoveToEx(g_hdc_back, (int)sa.x, (int)sa.y, nullptr);
                    LineTo(g_hdc_back, (int)sb.x, (int)sb.y);
                }
            }

            if (cfg::show_name && p.name[0]) {
                char buf[200];
                if (cfg::show_distance)
                    sprintf(buf, "%s [%.0fm]", p.name, p.dist);
                else
                    sprintf(buf, "%s", p.name);
                draw_text(g_hdc_back, (x1+x2)/2 - (int)(strlen(buf)*3), y1-14, buf, RGB(255,255,255));
            } else if (cfg::show_distance) {
                char buf[32]; sprintf(buf, "%.0fm", p.dist);
                draw_text(g_hdc_back, (x1+x2)/2-16, y1-14, buf, RGB(255,220,100));
            }

            // hp number above bar
            if (cfg::show_health) {
                char hps[8]; sprintf(hps, "%d", p.hp);
                draw_text(g_hdc_back, x1-18, y2 - (int)(h * p.hp / 100.f) - 7, hps, RGB(200,255,200));
            }
        }
    }

    // watermark
    {
        const char* wm = "wqlete ESP";
        draw_text(g_hdc_back, sw-100, 8, wm, RGB(220, 30, 30));

        char st[64];
        sprintf(st, cfg::esp_on ? "ESP: ON  [INS=menu]" : "ESP: OFF [INS=menu]");
        draw_text(g_hdc_back, sw-170, 24, st, cfg::esp_on ? RGB(100,255,100) : RGB(255,80,80));
    }

    // debug bar (small, bottom)
    draw_text(g_hdc_back, 4, sh-16, g_dbg, RGB(80,80,80));

    // menu
    draw_menu(g_hdc_back, sw, sh);

    BitBlt(g_hdc_scr, 0, 0, sw, sh, g_hdc_back, 0, 0, SRCCOPY);
}

// ─── overlay window ───────────────────────────────────────────────────────────
static LRESULT CALLBACK wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_LBUTTONDOWN && g_menu_open)
        handle_menu_click(LOWORD(lp), HIWORD(lp));
    if (msg == WM_DESTROY) PostQuitMessage(0);
    return DefWindowProcW(hw, msg, wp, lp);
}

static bool create_overlay(RECT wr) {
    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc   = wndproc;
    wc.hInstance     = GetModuleHandleW(nullptr);
    wc.hbrBackground = (HBRUSH)GetStockObject(NULL_BRUSH);
    wc.lpszClassName = L"_wqlesp";
    RegisterClassExW(&wc);

    g_overlay = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TOOLWINDOW,
        L"_wqlesp", L"",
        WS_POPUP,
        wr.left, wr.top, wr.right-wr.left, wr.bottom-wr.top,
        nullptr, nullptr, GetModuleHandleW(nullptr), nullptr
    );
    if (!g_overlay) return false;

    SetLayeredWindowAttributes(g_overlay, RGB(0,0,0), 255, LWA_COLORKEY);
    MARGINS m{ -1,-1,-1,-1 };
    DwmExtendFrameIntoClientArea(g_overlay, &m);
    ShowWindow(g_overlay, SW_SHOWNOACTIVATE);
    return true;
}

static void set_clickthrough(bool on) {
    LONG ex = GetWindowLongW(g_overlay, GWL_EXSTYLE);
    if (on)  ex |=  WS_EX_TRANSPARENT;
    else     ex &= ~WS_EX_TRANSPARENT;
    SetWindowLongW(g_overlay, GWL_EXSTYLE, ex);
}

// ─── main ─────────────────────────────────────────────────────────────────────
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    DWORD pid = 0;
    while (!pid) { pid = find_pid(L"cs2.exe"); Sleep(1500); }

    g_proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!g_proc) {
        MessageBoxW(nullptr, L"OpenProcess failed — Yönetici olarak çalıştır", L"wqlete", MB_ICONERROR);
        return 1;
    }

    SIZE_T csz = 0;
    while (!g_client) { g_client = find_mod(pid, L"client.dll", &csz); Sleep(500); }

    // sig scan
    {
        std::vector<u8> mem(csz); SIZE_T rd = 0;
        ReadProcessMemory(g_proc, (LPCVOID)g_client, mem.data(), csz, &rd);
        do_scan(mem.data(), rd);
    }

    if (!G_ok) {
        wchar_t buf[256];
        swprintf(buf, 256, L"Sig scan:\n  EntityList:  %s\n  LocalCtrl:   %s\n  ViewMatrix:  %s",
            G_EL?L"OK":L"FAIL", G_LC?L"OK":L"FAIL", G_VM?L"OK":L"FAIL");
        MessageBoxW(nullptr, buf, L"wqlete", MB_ICONWARNING);
    }

    HWND gw = nullptr;
    while (!gw) { gw = FindWindowW(nullptr, L"Counter-Strike 2"); Sleep(500); }

    RECT wr{}, cr{};
    GetWindowRect(gw, &wr); GetClientRect(gw, &cr);
    if (cr.right  > 0) g_sw.store(cr.right);
    if (cr.bottom > 0) g_sh.store(cr.bottom);

    // Client area'nın ekran konumunu al (title bar / border offset'ini sıfırlar)
    POINT cl_pt = {0, 0};
    ClientToScreen(gw, &cl_pt);
    RECT overlay_rc = { cl_pt.x, cl_pt.y, cl_pt.x + cr.right, cl_pt.y + cr.bottom };

    if (!create_overlay(overlay_rc)) {
        MessageBoxW(nullptr, L"Overlay failed", L"wqlete", MB_ICONERROR);
        return 1;
    }

    set_clickthrough(true); // start click-through; menu disables it

    CreateThread(nullptr, 0, reader_thread, nullptr, 0, nullptr);

    bool ins_prev = false, end_prev = false;
    MSG msg{};

    for (;;) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto done;
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }

        // INSERT — toggle menu (and click-through accordingly)
        bool ins_now = (GetAsyncKeyState(VK_INSERT) & 0x8000) != 0;
        if (ins_now && !ins_prev) {
            g_menu_open = !g_menu_open;
            set_clickthrough(!g_menu_open);
        }
        ins_prev = ins_now;

        if (GetAsyncKeyState(VK_END) & 0x8000) break;

        DWORD code = 0;
        if (!GetExitCodeProcess(g_proc, &code) || code != STILL_ACTIVE) break;

        // track game window — client area coords (title bar / border fix)
        if (gw) {
            RECT c2{};
            GetClientRect(gw, &c2);
            if (c2.right  > 0) g_sw.store(c2.right);
            if (c2.bottom > 0) g_sh.store(c2.bottom);
            POINT pt2 = {0, 0};
            ClientToScreen(gw, &pt2);
            SetWindowPos(g_overlay, HWND_TOPMOST,
                pt2.x, pt2.y, c2.right, c2.bottom,
                SWP_NOACTIVATE | SWP_NOSENDCHANGING);
        }

        render();
        Sleep(10);
    }

done:
    CloseHandle(g_proc);
    return 0;
}
