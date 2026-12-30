// user_rules.yar - your own YARA rules (written for a sample or its variants).
//
// Binary Triage scans every sample with this file, next to the Malpedia pack.
// When one of these rules matches:
//   * the Triage tab and the Report show "MATCH <family> - your rule <rule> (user_rules.yar)";
//   * it counts as strong evidence of a known family (+40, the same as a curated Malpedia rule);
//   * no new YARA rule is generated - the YARA tab says "Already covered by <rule>" and offers
//     "Generate anyway" if you still want a sample-specific rule.
//
// "Update family rules" (Malpedia) never touches this file. Disable one of your rules without
// deleting it by adding its name to disabled.txt.
//
// Naming: the family shown is taken from the rule name ("win_" prefix and "_w1"-style suffixes
// are dropped), e.g. rule win_mystealer_w1 -> "Mystealer". Paste a rule from the YARA tab
// ("Copy rule") below to keep it for this sample's variants.
//
// Example (kept as a comment so the file loads with no rules):
//
// rule win_mystealer_w1
// {
//     meta:
//         author = "analyst"
//         description = "MyStealer config decryption loop"
//     strings:
//         $s1 = "Mutex already exist" ascii wide
//         $c1 = { 8A 04 0E 34 ?? 88 04 0F 41 3B CA 72 F4 }
//     condition:
//         uint16(0) == 0x5A4D and filesize < 5MB and ($s1 or $c1)
// }

import "pe"

rule MAL_Win32_Ransomware_53EEDDC2 : malware ransomware
{
    meta:
        description    = "Detects Go Ransomware sample 1271E4D3D5D82645DC2AC452205AD97B.fil via author strings and patterns from main.Suicide, main.Steal, main.getGeckoCookies, main.getDiscord"
        author         = "Pushpendra Bharala"
        date           = "2026-11-21"
        hash           = "53eeddc24c12d822c3175c72fb7bde559896058c75892a71025d5ab21892844e"
        classification = "MALWARE"
        malware_type   = "Ransomware"
        confidence     = "97%"
        generalization = "balanced"
        note           = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "wallet" ascii // suspicious keyword - main.tonResolve

        // MD5/SHA-1 initial state: main.Suicide @ 0x8DC127 (35/44 bytes fixed, 2x in sample)
        $c1 = {
            E8 ?? ?? ?? ??        // call runtime_newobject
            8B 44 24 ??           // mov eax, [esp+2ECh+var_2E8]
            89 84 24 ?? ?? ?? ??  // mov [esp+2ECh+var_3C], eax
            90                    // nop
            C7 00 01 23 45 67     // mov dword ptr [eax], 67452301h
            C7 40 04 89 AB CD EF  // mov dword ptr [eax+4], 0EFCDAB89h
            C7 40 08 FE DC BA 98  // mov dword ptr [eax+8], 98BADCFEh
            C7 40 0C 76 54 32 10  // mov dword ptr [eax+0Ch], 10325476h
        }

        // behaviour:credential theft: main.Steal @ 0x8E634B (31/39 bytes fixed, 1x in sample)
        $c2 = {
            89 2C 24              // mov dword ptr [esp+0A78h+var_A78.wall], ebp
            89 4C 24 ??           // mov dword ptr [esp+0A78h+var_A78.wall+4], ecx
            89 54 24 ??           // mov dword ptr [esp+0A78h+var_A78.ext], edx
            89 5C 24 ??           // mov dword ptr [esp+0A78h+var_A78.ext+4], ebx
            FF D0                 // call eax
            31 C0                 // xor eax, eax
            EB ??                 // jmp short loc_8E63B3
            89 08                 // mov [eax], ecx
            66 C7 40 18 08 00     // mov word ptr [eax+18h], 8
            8D 8C 24 ?? ?? ?? ??  // lea ecx, [esp+0A78h+var_2A8]
            89 0C 24              // mov dword ptr [esp+0A78h+var_A78.wall], ecx
        }

        // behaviour:credential theft: main.getGeckoCookies @ 0x8EB4D0 (32/43 bytes fixed, 1x in sample)
        $c3 = {
            8B 6C 24 ??           // mov ebp, [esp+0ECh+var_B4]
            8B 5C 24 ??           // mov ebx, [esp+0ECh+var_B0]
            8B 44 24 ??           // mov eax, [esp+0ECh+var_9C]
            E9 ?? ?? ?? ??        // jmp loc_8EB339
            8B 8C 24 ?? ?? ?? ??  // mov ecx, [esp+0ECh+var_C]
            8B 11                 // mov edx, [ecx]
            8B 59 04              // mov ebx, [ecx+4]
            85 D2                 // test edx, edx
            0F 94 C2              // setz dl
            85 DB                 // test ebx, ebx
            0F 94 C3              // setz bl
            21 D3                 // and ebx, edx
            84 DB                 // test bl, bl
        }

        // behaviour:credential theft: main.getDiscord @ 0x8EBCC9 (31/38 bytes fixed, 1x in sample)
        $c4 = {
            89 5C 24 ??           // mov [esp+178h+var_100], ebx
            8D 04 D0              // lea eax, [eax+edx*8]
            8B 08                 // mov ecx, [eax]
            89 4C 24 ??           // mov [esp+178h+var_104], ecx
            8B 40 04              // mov eax, [eax+4]
            89 84 24 ?? ?? ?? ??  // mov [esp+178h+var_B0], eax
            8B 49 10              // mov ecx, [ecx+10h]
            89 04 24              // mov [esp+178h+var_178], eax
            FF D1                 // call ecx
            0F B6 44 24 ??        // movzx eax, byte ptr [esp+178h+var_174.ptr]
            84 C0                 // test al, al
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 25MB and
        (
            ( 1 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win32_Loader_DLL_side_loading_BA701D03 : malware loader_dll_side_loading
{
    meta:
        description         = "Detects Rust Loader (DLL side-loading) sample A0A7021495BEC8FBA583A9CDA0646E2C via author strings and patterns from sub_1000FBD8, sub_1003D2C2, sub_10067865, sub_100729CF"
        author              = "Pushpendra Bharala"
        date                = "2026-11-25"
        hash                = "ba701d03999b38c63d37c4605d37702e07aa1ddc4136a6f91cb9b09f6a915316"
        classification      = "MALWARE"
        malware_type        = "Loader (DLL side-loading)"
        confidence          = "78%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "'..= | !nullboolcharstri8i16i32i64i128isizeu8u16u32u64u128usizef32f64!...__R" ascii // distinctive author string - sub_10062436
        $s2 = "Utf8Errorvalid_up_toerror_lenrvmpmllqmofyrazcatffdsiivfmk" ascii // distinctive author string - sub_1006C07D
        $s3 = "Error.llvm.phwzvqumfnsczxdnamquwbputfyroserwylfaaqfbzksmefyhpeluokmwlpjetzocnisqqlyjewzfksdtvnqfpiqsgqbdypddlxatzpc" ascii // distinctive author string - sub_1005B653
        $s4 = "Unexpected number of bytes for incomplete UTF-8 codepoint." ascii // distinctive author string - sub_1007DAC0
        $s5 = "__rust_end_short_backtrace__rust_begin_short_backtraces" ascii // distinctive author string - sub_10068C03
        $s6 = "9internal error: entered unreachable code: str::from_utf8(" ascii // distinctive author string - sub_10062AFB
        $s7 = "?`fmt::Error`s should be impossible without a `fmt::Formatter`" ascii // distinctive author string - sub_10060411
        $s8 = "Hdpmjqbcmafqzfgetiezehjmpoxzrjbjkxmiolmyyhy during or after destruction:" ascii // distinctive author string - sub_1007C71E
        $s9 = "a Display implementation returned an error unexpectedlyapi-msext-ms.DLLlrvashrohh" ascii // distinctive author string - sub_1007D372
        $s10 = "dghrtkrofvqjutxynsjnthqro on an `Err` valuetxhjygwtajenojjxxrzkgkkufuuueqlqeaskklt(new_len)" ascii // distinctive author string - sub_1007D28C

        // XOR decryption loop: sub_1000FBD8 @ 0x100100A3 (30/37 bytes fixed, 1x in sample)
        $c1 = {
            C1 E5 10           // shl ebp, 10h
            09 EF              // or edi, ebp
            0F AF 4C 24 ??     // imul ecx, [esp+4Ch+var_3C]
            2B 4C 24 ??        // sub ecx, [esp+4Ch+var_38]
            31 CE              // xor esi, ecx
            31 F7              // xor edi, esi
            8B 74 24 ??        // mov esi, [esp+4Ch+var_40]
            8B 14 17           // mov edx, [edi+edx]
            39 F2              // cmp edx, esi
            0F 82 ?? ?? ?? ??  // jb loc_1000FE2C
            89 E0              // mov eax, esp
            89 E1              // mov ecx, esp
        }

        // API-hashing routine: sub_1003D2C2 @ 0x1003D3B1 (43/43 bytes fixed, 1x in sample)
        $c2 = {
            0F AF D6           // imul edx, esi
            03 10              // add edx, [eax]
            C7 00 FA 7F 43 00  // mov dword ptr [eax], 437FFAh
            C7 00 06 11 FA 6C  // mov dword ptr [eax], 6CFA1106h
            C7 00 62 E6 09 D0  // mov dword ptr [eax], 0D009E662h
            C7 00 57 EC 7B 49  // mov dword ptr [eax], 497BEC57h
            8B 30              // mov esi, [eax]
            C7 00 FB A1 BB FF  // mov dword ptr [eax], 0FFBBA1FBh
            C7 00 31 5F 3B 06  // mov dword ptr [eax], 63B5F31h
        }

        // dynamic resolution: sub_10067865 @ 0x1006799B (39/44 bytes fixed, 1x in sample)
        $c3 = {
            83 FE 20           // cmp esi, 20h
            0F 87 ?? ?? ?? ??  // ja loc_10067BB9
            88 C5              // mov ch, al
            80 E5 0F           // and ch, 0Fh
            88 EA              // mov dl, ch
            88 E9              // mov cl, ch
            80 CA 30           // or dl, 30h
            80 C1 37           // add cl, 37h
            80 FD 0A           // cmp ch, 0Ah
            0F B6 D2           // movzx edx, dl
            0F B6 C9           // movzx ecx, cl
            0F 42 CA           // cmovb ecx, edx
            C1 E8 04           // shr eax, 4
            88 4C 34 ??        // mov [esp+esi+4Ch+Name], cl
            4E                 // dec esi
        }

        // dynamic resolution: sub_100729CF @ 0x100729E9 (23/38 bytes fixed, 1x in sample)
        $c4 = {
            33 C5                 // xor eax, ebp
            50                    // push eax
            8D 45 ??              // lea eax, [ebp+var_C]
            64 A3 ?? ?? ?? ??     // mov large fs:0, eax
            8D 45 ??              // lea eax, [ebp+phModule]
            C7 45 ?? 00 00 00 00  // mov [ebp+phModule], 0
            50                    // push eax
            68 ?? ?? ?? ??        // push offset aMscoreeDll
            6A 00                 // push 0
            FF 15 ?? ?? ?? ??     // call ds:GetModuleHandleExW
            85 C0                 // test eax, eax
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win64_Evasive_loader_backdoor_API_hashing_anti_33B3E775 : malware evasive_loader_backdoor_api_ha
{
    meta:
        description         = "Detects Evasive loader / backdoor (API hashing, anti-analysis) sample 35092C430DE1B1B149BC1B7EAD459F61.fil via author strings and patterns from sub_180004754, sub_180005CA0"
        author              = "Pushpendra Bharala"
        date                = "2026-12-04"
        hash                = "33b3e775e4c846cd553276b4590c6c87468d27b1cca19360dec4111393925288"
        md5                 = "35092c430de1b1b149bc1b7ead459f61"
        classification      = "MALWARE"
        malware_type        = "Evasive loader / backdoor (API hashing, anti-analysis)"
        confidence          = "84%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "|gNNWr}!" ascii // distinctive author string - StartAddress

        // TEA/XTEA/XXTEA delta (also golden-ratio hashing): sub_180004754 @ 0x180004754 (28/33 bytes fixed, 1x in sample)
        $c1 = {
            0F 31              // rdtsc
            33 05 ?? ?? ?? ??  // xor eax, cs:dword_18000D1DF
            89 C1              // mov ecx, eax
            85 C9              // test ecx, ecx
            75 ??              // jnz short loc_180004767
            B9 B9 79 37 9E     // mov ecx, 9E3779B9h
            89 C8              // mov eax, ecx
            C1 E0 0D           // shl eax, 0Dh
            31 C1              // xor ecx, eax
            89 C8              // mov eax, ecx
            C1 E8 11           // shr eax, 11h
            31 C1              // xor ecx, eax
        }

        // anti analysis: sub_180005CA0 @ 0x180005CB4 (20/26 bytes fixed, 1x in sample)
        $c2 = {
            48 8B 7B 60     // mov rdi, [rbx+60h]
            E8 ?? ?? ?? ??  // call sub_18000524B
            3D 59 DA 22 79  // cmp eax, 7922DA59h
            74 ??           // jz short loc_180005CC9
            48 8B 36        // mov rsi, [rsi]
            EB ??           // jmp short loc_180005CB0
            48 8B 43 30     // mov rax, [rbx+30h]
            C3              // retn
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 130KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 1 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win64_Loader_ApiHash_C023169E : malware loader backdoor api_hashing
{
    meta:
        description         = "Detects a 64-bit evasive loader or backdoor using API-hash routines and anti-analysis checks."
        author              = "Pushpendra Bharala"
        date                = "2026-12-04"
        hash                = "c023169e7fec35b361b82a26d770d0b711baf33f7d6a46f69ba4600f1873338a"
        md5                 = "d77cbcd61519615441a563d12dae8c18"
        classification      = "MALWARE"
        malware_type        = "Evasive loader / backdoor (API hashing, anti-analysis)"
        confidence          = "84%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "\"5!8RUSvs~q" ascii // distinctive author string - StartAddress
        $s2 = ">\x0D\nyIP)t&?0" ascii // distinctive author string - StartAddress
        $s3 = "viQXXL" ascii // distinctive author string - StartAddress

        // TEA/XTEA/XXTEA delta (also golden-ratio hashing): sub_180004DFF @ 0x180004DFF (28/33 bytes fixed, 1x in sample)
        $c1 = {
            0F 31              // rdtsc
            33 05 ?? ?? ?? ??  // xor eax, cs:dword_18000CCEC
            89 C1              // mov ecx, eax
            85 C9              // test ecx, ecx
            75 ??              // jnz short loc_180004E12
            B9 B9 79 37 9E     // mov ecx, 9E3779B9h
            89 C8              // mov eax, ecx
            C1 E0 0D           // shl eax, 0Dh
            31 C1              // xor ecx, eax
            89 C8              // mov eax, ecx
            C1 E8 11           // shr eax, 11h
            31 C1              // xor ecx, eax
        }

        // anti analysis: sub_180004433 @ 0x180004447 (20/26 bytes fixed, 1x in sample)
        $c2 = {
            48 8B 7B 60     // mov rdi, [rbx+60h]
            E8 ?? ?? ?? ??  // call loc_18000559F
            3D 27 B5 80 80  // cmp eax, 8080B527h
            74 ??           // jz short loc_18000445C
            48 8B 36        // mov rsi, [rsi]
            EB ??           // jmp short loc_180004443
            48 8B 43 30     // mov rax, [rbx+30h]
            C3              // retn
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 122KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 2 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win64_Loader_Injector_6C049289 : malware loader injector
{
    meta:
        description         = "Detects a 64-bit Windows loader that XOR-decrypts data, dynamically resolves functions, and handles executable-path files."
        author              = "Pushpendra Bharala"
        date                = "2026-12-04"
        hash                = "6c04928965d51c812150cad1ce65d7eaa58d450f3870083e6cf5ac43f4dc015e"
        md5                 = "47d772de53fd3c3dca05893e3592c9a3"
        classification      = "MALWARE"
        malware_type        = "Loader / injector (AI-raised)"
        confidence          = "86%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: invalid - file modified after signing - digest mismatch (TRUST_E_BAD_DIGEST)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "vector<T> too long" ascii // distinctive author string - sub_1800012D0
        $s2 = "list<T> too long" ascii // distinctive author string - sub_180002930
        $s3 = "invalid string position" ascii // distinctive author string - _get_executable_path
        $s4 = "bad function call" ascii // distinctive author string - _throw_bad_function_call
        $s5 = "string too long" ascii // distinctive author string - sub_180002100
        $s6 = "bad allocation" ascii // distinctive author string - sub_1800041B0
        $s7 = "bad exception" ascii // distinctive author string - sub_180004F00
        $s8 = "bad array new length" ascii // distinctive author string - sub_180004210

        // XOR decryption loop: sub_180022240 @ 0x1800225AE (21/23 bytes fixed, 1x in sample)
        $c1 = {
            41 FF C1     // inc r9d
            48 8D 0C 18  // lea rcx, [rax+rbx]
            83 E0 1F     // and eax, 1Fh
            8A 44 05 ??  // mov al, [rbp+rax+57h+var_A8]
            30 01        // xor [rcx], al
            44 3B CF     // cmp r9d, edi
            72 ??        // jb short loc_1800225AB
            33 C0        // xor eax, eax
        }

        // dynamic resolution: _load_cef2623_interface @ 0x180001ED0 (41/44 bytes fixed, 2x in sample)
        $c2 = {
            48 85 C0        // test rax, rax
            74 ??           // jz short loc_180001EEA
            FF D0           // call rax
            48 8B 4B 08     // mov rcx, [rbx+8]
            48 89 43 08     // mov [rbx+8], rax
            48 85 C9        // test rcx, rcx
            74 ??           // jz short loc_180001EEA
            48 8B 01        // mov rax, [rcx]
            FF 10           // call qword ptr [rax]
            90              // nop
            48 83 7B 08 00  // cmp qword ptr [rbx+8], 0
            40 0F 95 C7     // setnz dil
            48 8B 44 24 ??  // mov rax, [rsp+78h+var_18]
            48 83 F8 08     // cmp rax, 8
        }

        // file: _get_executable_path @ 0x180001B0A (39/43 bytes fixed, 1x in sample)
        $c3 = {
            4C 89 4B 10     // mov [rbx+10h], r9
            48 83 7B 18 08  // cmp qword ptr [rbx+18h], 8
            72 ??           // jb short loc_180001B1A
            48 8B 03        // mov rax, [rbx]
            EB ??           // jmp short loc_180001B1D
            48 8B C3        // mov rax, rbx
            66 42 89 3C 48  // mov [rax+r9*2], di
            48 8B C3        // mov rax, rbx
            48 8B 5C 24 ??  // mov rbx, [rsp+38h+arg_10]
            48 8B 74 24 ??  // mov rsi, [rsp+38h+arg_18]
            48 83 C4 30     // add rsp, 30h
            5F              // pop rdi
            C3              // retn
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 252KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 6 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win32_RAT_ChaChaCipher_204B28EC : malware rat
{
    meta:
        description         = "Detects 32-bit Windows malware using the ChaCha/Salsa20 constant in its code patterns."
        author              = "Pushpendra Bharala"
        date                = "2026-12-04"
        hash                = "204b28ec3ee58063b394bda7d957566bbfac50d816d860d239b165dd478056be"
        md5                 = "a650d7f8fd5f4966d37de306845bf6e8"
        classification      = "MALWARE"
        malware_type        = "Ransomware \x14 likely AsyncRAT / DcRAT"
        confidence          = "97%"
        family_hint         = "AsyncRAT / DcRAT (asyncclient, masterkey)"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" ascii // distinctive author string - sub_1012ADE0
        $s2 = "ConvertInterfaceIndexToLuidConvertInterfaceLuidToNameW\\" ascii // distinctive author string - sub_100A9AC0
        $s3 = "ConvertInterfaceNameToLuidWConvertInterfaceLuidToIndex" ascii // distinctive author string - sub_100BAB00
        $s4 = "expected return type of startFn to be 'u8', 'noreturn', '!noreturn', 'void', or '!void'" ascii // distinctive author string - sub_101206E0
        $s5 = "Failed to read debug info from filesystem, trace may be incomplete" ascii // distinctive author string - sub_10010570
        $s6 = "Ran out of memory loading debug info, trace may be incomplete" ascii // distinctive author string - sub_10011440
        $s7 = "cmd.exe /d /e:ON /v:OFF /c \"" ascii // executable or script name - sub_100EB040
        $s8 = "(additional stack frames may have been skipped...)" ascii // distinctive author string - sub_10003430
        $s9 = "additional stack frames skipped due to buffer size limitations...)" ascii // distinctive author string - sub_100049B0
        $s10 = "index out of bounds: index , len integer overflow" ascii // distinctive author string - sub_100A3640

        // ChaCha/Salsa20 'expa' constant: sub_100D2C60 @ 0x100D2D22 (30/43 bytes fixed, 1x in sample)
        $c1 = {
            8B 45 ??              // mov eax, [ebp+var_54]
            89 85 ?? ?? ?? ??     // mov [ebp+var_88], eax
            8B 85 ?? ?? ?? ??     // mov eax, [ebp+var_A4]
            C7 45 ?? 65 78 70 61  // mov [ebp+var_50], 61707865h
            C7 45 ?? 6E 64 20 33  // mov [ebp+var_4C], 3320646Eh
            C7 45 ?? 32 2D 62 79  // mov [ebp+var_48], 79622D32h
            C7 45 ?? 74 65 20 6B  // mov [ebp+var_44], 6B206574h
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 22MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        ( 7 of ($s*) and 1 of ($c*) )
}

import "pe"

rule MAL_Win64_Loader_ApiHashing_EF942295 : malware loader backdoor rust
{
    meta:
        description         = "Detects a Rust 64-bit evasive loader/backdoor through code patterns for hashed dynamic API resolution and anti-analysis."
        author              = "Pushpendra Bharala"
        date                = "2026-12-04"
        hash                = "ef9422956ab509d72c9f53b33be961f11e83c191f2b73531061683888ca88876"
        md5                 = "cd151d208abaf73db27ba6bec4ad0679"
        classification      = "MALWARE"
        malware_type        = "Evasive loader / backdoor (API hashing, anti-analysis)"
        confidence          = "84%"
        generalization      = "balanced"
        file_type           = "PE EXE"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "punycode{EmptyInvalidDigitPosOverflowNegOverflowZero" ascii // distinctive author string - _format_punycode_error
        $s2 = "`fmt::Error` from `SizeLimitedFmtAdapter` was discarded" ascii // distinctive author string - sub_140014FD2
        $s3 = "`fmt::Error`s should be impossible without a `fmt::Formatter`" ascii // distinctive author string - sub_1400134CC
        $s4 = "note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace." ascii // distinctive author string - _format_rust_stack_backtrace
        $s5 = "called `Option::unwrap()` on a `None` value" ascii // distinctive author string - sub_140029FC0
        $s6 = "called `Result::unwrap()` on an `Err` value" ascii // distinctive author string - _parse_input
        $s7 = "internal error: entered unreachable code" ascii // distinctive author string - sub_140010B08
        $s8 = "__rust_begin_short_backtrace" ascii // distinctive author string - sub_14000A610
        $s9 = "__rust_end_short_backtrace" ascii // distinctive author string - sub_14000A610
        $s10 = "panic in a function that cannot unwind" ascii // distinctive author string - sub_14002A346

        // dynamic resolution: _set_current_thread_description @ 0x140008D24 (30/43 bytes fixed, 1x in sample)
        $c1 = {
            48 85 C0              // test rax, rax
            4C 8D 05 ?? ?? ?? ??  // lea r8, _set_last_error
            4C 0F 45 C0           // cmovnz r8, rax
            EB ??                 // jmp short loc_140008D3B
            4C 8D 05 ?? ?? ?? ??  // lea r8, _set_last_error
            4C 89 05 ?? ?? ?? ??  // mov cs:off_1400D2068, r8
            48 89 F9              // mov rcx, rdi
            48 89 F2              // mov rdx, rsi
            48 83 C4 20           // add rsp, 20h
            5F                    // pop rdi
            5E                    // pop rsi
            5D                    // pop rbp
        }

        // dynamic resolution: _query_inline_symbol_info @ 0x140005D3A (38/44 bytes fixed, 1x in sample)
        $c2 = {
            4C 89 7C 24 ??        // mov [rsp+1210h+lpMultiByteStr], r15
            45 31 E4              // xor r12d, r12d
            48 89 F9              // mov rcx, rdi
            4C 89 FA              // mov rdx, r15
            45 31 C0              // xor r8d, r8d
            4D 89 F9              // mov r9, r15
            41 FF D6              // call r14
            83 F8 01              // cmp eax, 1
            75 ??                 // jnz short loc_140005D63
            41 FF C5              // inc r13d
            44 8B A5 ?? ?? ?? ??  // mov r12d, dword ptr [rbp+1190h+MultiByteStr]
            44 89 EE              // mov esi, r13d
            44 01 E6              // add esi, r12d
        }

        // anti analysis: sub_140001FC0 @ 0x1400029F0 (43/44 bytes fixed, 1x in sample)
        $c3 = {
            44 8D 1C 08     // lea r11d, [rax+rcx]
            41 C1 C3 0B     // rol r11d, 0Bh
            41 31 EB        // xor r11d, ebp
            45 8D 3C 03     // lea r15d, [r11+rax]
            41 C1 C7 0E     // rol r15d, 0Eh
            41 31 F7        // xor r15d, esi
            43 8D 34 1F     // lea esi, [r15+r11]
            C1 C6 12        // rol esi, 12h
            31 CE           // xor esi, ecx
            48 8B 4C 24 ??  // mov rcx, [rsp+758h+var_700]
            44 8D 14 0F     // lea r10d, [rdi+rcx]
            41 C1 C2 08     // rol r10d, 8
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 2MB and
        pe.is_pe and not pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win32_Loader_RegistryDropper_1994D73E : malware loader dropper
{
    meta:
        description         = "Detects a 32-bit Windows loader/dropper with patterns covering API hashing, dynamic resolution, file installation, registry updates, and anti-analysis."
        author              = "Pushpendra Bharala"
        date                = "2026-12-05"
        hash                = "1994d73e3f04cdcc7313ebeabc6b6e060c0a6fb8f02a466bc596dbbb305e6748"
        md5                 = "d8c1b5c8d1239c6a482536562a4db103"
        classification      = "MALWARE"
        malware_type        = "Loader / Dropper"
        confidence          = "84%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "Unknown pseudo relocation protocol version %d." ascii // distinctive author string - _apply_pseudo_relocations
        $s2 = "VirtualQuery failed for %d bytes at address %p" ascii // distinctive author string - _adjust_memory_protections
        $s3 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii // distinctive author string - _apply_pseudo_relocations
        $s4 = "VirtualProtect failed with code 0x%x" ascii // distinctive author string - _adjust_memory_protections
        $s5 = "Mingw-w64 runtime failure:" ascii // distinctive author string - _report_mingw_runtime_failure
        $s6 = "Unknown pseudo relocation bit size %d." ascii // distinctive author string - _apply_pseudo_relocations
        $s7 = "Address %p has no image-section" ascii // distinctive author string - _adjust_memory_protections

        // API-hashing routine: _copy_install_file_and_update_registry @ 0x6EB42D7C (23/28 bytes fixed, 1x in sample)
        $c1 = {
            FF D0                    // call eax
            83 EC 0C                 // sub esp, 0Ch
            C7 04 24 75 38 00 3E     // mov [esp+0Ch+hModule], 3E003875h
            E8 ?? ?? ?? ??           // call sub_6EB4171F
            C7 44 24 ?? 1D C9 68 57  // mov [esp+0Ch+lpFilename], 5768C91Dh
            89 04 24                 // mov [esp+0Ch+hModule], eax
        }

        // API-hashing routine: StartAddress @ 0x6EB44647 (26/35 bytes fixed, 1x in sample)
        $c2 = {
            C7 04 24 75 38 00 3E     // mov [esp+0A88h+lpMutexAttributes], 3E003875h
            E8 ?? ?? ?? ??           // call sub_6EB4171F
            89 45 ??                 // mov [ebp+var_10], eax
            83 7D ?? 00              // cmp [ebp+var_10], 0
            74 ??                    // jz short loc_6EB446C2
            C7 44 24 ?? 66 AF 9D AF  // mov [esp+0A88h+bInitialOwner], 0AF9DAF66h
            8B 45 ??                 // mov eax, [ebp+var_10]
            89 04 24                 // mov [esp+0A88h+lpMutexAttributes], eax
        }

        // dynamic resolution: sub_6EB448E3 @ 0x6EB44965 (34/44 bytes fixed, 1x in sample)
        $c3 = {
            8D 45 ??              // lea eax, [ebp+ProcName]
            89 44 24 ??           // mov [esp+68h+lpProcName], eax
            8B 45 ??              // mov eax, [ebp+hModule]
            89 04 24              // mov [esp+68h+lpLibFileName], eax
            A1 ?? ?? ?? ??        // mov eax, ds:__imp_GetProcAddress
            FF D0                 // call eax
            83 EC 08              // sub esp, 8
            89 45 ??              // mov [ebp+lpAddress], eax
            C7 45 ?? EF BE AD DE  // mov [ebp+var_48], 0DEADBEEFh
            8B 45 ??              // mov eax, [ebp+var_48]
            3D FE CA AD DE        // cmp eax, 0DEADCAFEh
            0F 94 C0              // setz al
        }

        // dynamic resolution: sub_6EB44A23 @ 0x6EB44AA5 (34/44 bytes fixed, 1x in sample)
        $c4 = {
            8D 45 ??              // lea eax, [ebp+ProcName]
            89 44 24 ??           // mov [esp+68h+lpProcName], eax
            8B 45 ??              // mov eax, [ebp+hModule]
            89 04 24              // mov [esp+68h+lpModuleName], eax
            A1 ?? ?? ?? ??        // mov eax, ds:__imp_GetProcAddress
            FF D0                 // call eax
            83 EC 08              // sub esp, 8
            89 45 ??              // mov [ebp+lpAddress], eax
            C7 45 ?? BE BA FE CA  // mov [ebp+var_4C], 0CAFEBABEh
            8B 45 ??              // mov eax, [ebp+var_4C]
            3D EF BE AD DE        // cmp eax, 0DEADBEEFh
            0F 94 C0              // setz al
        }

        // anti analysis: sub_6EB41014 @ 0x6EB41149 (30/43 bytes fixed, 1x in sample)
        $c5 = {
            85 C0                    // test eax, eax
            74 ??                    // jz short loc_6EB4116C
            A1 ?? ?? ?? ??           // mov eax, ds:off_6EB5B158
            8B 55 ??                 // mov edx, [ebp+arg_8]
            89 54 24 ??              // mov [esp+58h+var_50], edx
            C7 44 24 ?? 02 00 00 00  // mov [esp+58h+Last], 2
            8B 55 ??                 // mov edx, [ebp+arg_0]
            89 14 24                 // mov [esp+58h+dwMilliseconds], edx
            FF D0                    // call eax
            83 EC 0C                 // sub esp, 0Ch
            A1 ?? ?? ?? ??           // mov eax, ds:dword_6EB6A000
            83 C0 01                 // add eax, 1
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 120MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 5 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
rule MAL_Win64_MZER_BOF_Backdoor
{
    meta:
        description = "pe2shc-style MZER reflective C++ backdoor with HTTP(S)/proxy C2, ip.sb lookup and Beacon-compatible BOF loader"
		author = "Pushpendra Bharala"
        date = "2026-12-06"
        hash1 = "1dc82b70ac974175901a49e12fa00fd6"
        hash2 = "528492e8256d14adfaf55370ec25a4a8"
        hash3 = "5f65c76067f4314821992e7601e86445"
        hash4 = "6f48e69e2d8f51e793f3060d2b3b6eed"
    strings:
        // MZER ; call $+5 ; pop rcx ; sub rcx,9 ; mov rax,rcx ; add rax,imm32 ; call rax ; ret
        $stub   = { 4D 5A 45 52 E8 00 00 00 00 59 48 83 E9 09 48 8B C1 48 05 ?? ?? ?? ?? FF D0 C3 }
        $ipsb   = "Host: ip.sb" ascii
        $ua     = "User-Agent: curl/8.4.0" ascii
        $part   = "part-%zu" ascii
        $dll    = "ExceptionDPI.dll" ascii
        $proxy  = "Proxy-Connection: Keep-Alive" ascii
        // "__imp_Beacon" XOR 0xAA
        $bof_x  = { F5 F5 C3 C7 DA F5 E8 CF CB C9 C5 C4 }
        // "__imp_toWideChar" XOR 0xAA
        $bof_x2 = { F5 F5 C3 C7 DA F5 DE C5 FD C3 CE CF E9 C2 CB D8 }
    condition:
        ($stub at 0 and 2 of ($ipsb, $ua, $part, $dll, $proxy, $bof_x, $bof_x2))
        or (uint16(0) == 0x5A4D and $bof_x and $bof_x2 and 2 of ($ipsb, $ua, $part, $dll))
}

rule MAL_Win64_ConfigIni_Loader_FakeKrita
{
    meta:
        description = "Fake Krita module (krita_main export, internal name one_demo.exe): config.ini -> custom base64 -> RC4 x2 -> CreateThread"
        author = "Pushpendra Bharala"
		date = "2026-12-06"
        hash1 = "0366fcb7f998d4f59141775b9804fdb9"
    strings:
        $b64 = "yxwvutsrqponmlkjihgfedcba98765/+YXWVUTSRQPONMLKzABCDEFGHIJ01234Z@" ascii
        $int = "one_demo.exe" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        ( (pe.exports("krita_main") and ($b64 or $int)) or ($b64 and $int) )
}

rule MAL_Win64_ConfigIni_Loader_FakeSbieDll
{
    meta:
        description = "Fake Sandboxie SbieDll.dll (internal SbieDll_sa.dll): config.ini -> base64 -> XOR16 -> NtAllocateVirtualMemory/NtCreateThreadEx"
        date = "2026-12-06"
		author = "Pushpendra Bharala"
        hash1 = "f5464f0ddb0c638e8d094b3a9f0de4ea"
    strings:
        $int  = "SbieDll_sa.dll" ascii
        $n1   = "NtCreateThreadEx" ascii
        $n2   = "NtWriteVirtualMemory" ascii
        $n3   = "NtAllocateVirtualMemory" ascii
        $dec  = "Account Details" wide
        // 16-byte XOR key
        $key  = { 66 A8 FB 2B D1 A8 FB CA D7 86 AA 96 FF 7D E7 9A }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        (
            ($int and pe.exports("SbieDll_Hook")) or
            (pe.exports("SbieDll_Hook") and pe.exports("ooool")) or
            ($key and 2 of ($n*)) or
            ($int and 2 of ($n*) and $dec)
        )
}

rule MAL_Win64_Pioneer_WhatsApp_GitHub_Module
{
    meta:
        description = "MemoryModulePP-based loader / pioneer.dll 'bof-whatsapp_download' module: GitHub API downloader, python-3.12 dropper, sched task, WhatsApp restart"
        date = "2026-12-06"
		author = "Pushpendra Bharala"
        hash1 = "1a2459d806d9ef8bbb75db7258bbb592"
        hash2 = "9400ea67444f7ae22f78d6f6eff0be73"
    strings:
        $pdb1 = "\\hkws\\Release\\pioneer.pdb" ascii
        $pdb2 = "\\MemoryModulePP\\" ascii
        $bof  = "bof-whatsapp_download" ascii
        $ua   = "WinHTTP-GitHub-Downloader" wide
        $hdr  = "X-GitHub-Api-Version: 2022-11-28" wide
        $py   = "python-3.12.zip" ascii wide
        $wa   = "WhatsApp.Root.exe" ascii
        $pipe = "\\\\.\\pipe\\p%lu" ascii
        $sid  = "XML can't find the sid placeholder" ascii
    condition:
        uint16(0) == 0x5A4D and
        ( $pdb1 or $bof or ($ua and $hdr) or ($pdb2 and 2 of ($py, $wa, $pipe, $sid)) )
}

rule HKTL_Win64_Go_SMBFile_Downloader
{
    meta:
        description = "Go 'SMBFile' tool (go-smb2 + NTLM) for listing and downloading files from remote SMB shares"
        date = "2026-12-06"
		author = "Pushpendra Bharala"
        hash1 = "93cae954878c4bee121a71a132f4a3c1"
        hash2 = "c1f371016564b09afa673e2c41630fd3"
    strings:
        $mod  = "path\tSMBFile" ascii
        $mod2 = "mod\tSMBFile" ascii
        $smb  = "github.com/hirochachacha/go-smb2" ascii
        $f1   = "main.DownloadFile" ascii
        $f2   = "main.ListDir" ascii
    condition:
        uint16(0) == 0x5A4D and $smb and ($mod or $mod2 or ($f1 and $f2))
}

rule HKTL_Win64_Go_ChromeCookie_KeyStealer
{
    meta:
        description = "Go chrome-cookie get_key tool: reads Chrome Local State encrypted_key and decrypts via DPAPI"
        date = "2026-12-06"
		author = "Pushpendra Bharala"
        hash1 = "f623e1969e3a4c86ae18169984d85c6b"
    strings:
        $src = "chrome-cookie/get_key.go" ascii
        $fn  = "main.dpApiDecrypt" ascii
        $blb = "main.dataBlob" ascii
        $ek  = "encrypted_key" ascii
    condition:
        uint16(0) == 0x5A4D and ($src or ($fn and $blb and $ek))
}

import "pe"

rule MAL_Win64_Hacktool_C2Implant_5B3E56BF : malware hacktool c2 rust
{
    meta:
        description         = "Detects a Rust C2 implant with code patterns for XOR decryption, code injection or in-memory loading, and dynamic API resolution."
        author              = "Pushpendra Bharala"
        date                = "2026-12-09"
        hash                = "5b3e56bf299b067247eb4fb9d157701699c894795e67ba61cfeb19b3ad5c0a72"
        md5                 = "7480cd28539c2398685b88a81b475959"
        classification      = "MALWARE"
        malware_type        = "Hacktool / C2 implant"
        confidence          = "97%"
        generalization      = "balanced"
        file_type           = "PE EXE"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "fatal runtime error: failed to register fls atexit hook, aborting" ascii // suspicious keyword - sub_14005B880
        $s2 = "FFDHE2048FFDHE3072FFDHE4096FFDHE6144FFDHE8192MLKEM512MLKEM768MLKEM1024secp256r1MLKEM768X25519MLKEM768\x0DNamedGroup(0x" ascii // distinctive author string - sub_14003B440
        $s3 = "expectedpresentedSSLv2SSLv3TLSv1_0TLSv1_1TLSv1_2TLSv1_3DTLSv1_0DTLSv1_2DTLSv1_3" ascii // distinctive author string - sub_1400938F0
        $s4 = "hyper::ext::h1_reason_phrase::ReasonPhraseInit" ascii // distinctive author string - sub_1400B3B00
        $s5 = "cannot decrypt peer's message" ascii // suspicious keyword - sub_1400E85D0
        $s6 = "hyper_util::client::legacy::connect::http::HttpInfo" ascii // distinctive author string - sub_1400DF030
        $s7 = "reqwest::config::RequestConfig<reqwest::config::TotalTimeout>" ascii // distinctive author string - sub_1400A2990
        $s8 = "signature_algorithm_idpublic_key_algorithm_idHel" ascii // distinctive author string - sub_1400939F0
        $s9 = "NamedCurvesecp256r1secp384r1secp521r1X25519X448" ascii // distinctive author string - sub_14003B5A0
        $s10 = "A Tokio 1.x context was found, but IO is disabled. Call `enable_io` on the runtime builder to enable IO." ascii // distinctive author string - sub_140041A20

        // XOR decryption loop: sub_1401AD50D @ 0x1401AD70A (44/44 bytes fixed, 1x in sample)
        $c1 = {
            41 C1 C3 0C  // rol r11d, 0Ch
            44 01 F7     // add edi, r14d
            41 31 F8     // xor r8d, edi
            41 C1 C0 0C  // rol r8d, 0Ch
            44 01 D9     // add ecx, r11d
            41 31 CD     // xor r13d, ecx
            41 C1 C5 08  // rol r13d, 8
            44 01 C2     // add edx, r8d
            41 31 D6     // xor r14d, edx
            41 C1 C6 08  // rol r14d, 8
            44 01 EE     // add esi, r13d
            41 31 F3     // xor r11d, esi
            41 C1 C3 07  // rol r11d, 7
        }

        // code injection / in-memory loading: sub_140016200 @ 0x14001656C (38/42 bytes fixed, 1x in sample)
        $c2 = {
            4C 8B 7C 24 ??  // mov r15, [rsp+1C8h+lpCommandLine+8]
            4C 8B 74 24 ??  // mov r14, qword ptr [rsp+1C8h+var_158]
            48 83 F8 FF     // cmp rax, 0FFFFFFFFFFFFFFFFh
            74 ??           // jz short loc_1400165C6
            48 8B 4C 24 ??  // mov rcx, qword ptr [rsp+1C8h+var_158+8]
            48 89 06        // mov [rsi], rax
            4C 89 7E 08     // mov [rsi+8], r15
            4C 89 76 10     // mov [rsi+10h], r14
            48 89 4E 18     // mov [rsi+18h], rcx
            48 8B 17        // mov rdx, [rdi]
            48 85 D2        // test rdx, rdx
        }

        // dynamic resolution: sub_14005A1E0 @ 0x14005A458 (42/44 bytes fixed, 1x in sample)
        $c3 = {
            80 E2 0F        // and dl, 0Fh
            44 8D 42 30     // lea r8d, [rdx+30h]
            44 8D 4A 37     // lea r9d, [rdx+37h]
            80 FA 0A        // cmp dl, 0Ah
            41 0F B6 D0     // movzx edx, r8b
            45 0F B6 C1     // movzx r8d, r9b
            44 0F 42 C2     // cmovb r8d, edx
            44 88 44 0D ??  // mov [rbp+rcx+60h+var_91], r8b
            C1 E8 08        // shr eax, 8
            74 ??           // jz short loc_14005A4A0
            48 83 C1 FE     // add rcx, 0FFFFFFFFFFFFFFFEh
            48 83 F9 20     // cmp rcx, 20h
        }

        // dynamic resolution: sub_14005C310 @ 0x14005C344 (30/43 bytes fixed, 1x in sample)
        $c4 = {
            48 85 C0              // test rax, rax
            4C 8D 05 ?? ?? ?? ??  // lea r8, sub_14005C380
            4C 0F 45 C0           // cmovnz r8, rax
            EB ??                 // jmp short loc_14005C35B
            4C 8D 05 ?? ?? ?? ??  // lea r8, sub_14005C380
            4C 89 05 ?? ?? ?? ??  // mov cs:off_1402AB618, r8
            48 89 F9              // mov rcx, rdi
            48 89 F2              // mov rdx, rsi
            48 83 C4 20           // add rsp, 20h
            5F                    // pop rdi
            5E                    // pop rsi
            5D                    // pop rbp
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 6MB and
        pe.is_pe and not pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win64_XMRig_miner_B01686B5 : XMRig_miner
{
    meta:
        description         = "Detects c/c++ Ransomware sample FA2F508C7973B0F5408809C6B892BCF3.fil via author strings and patterns from sub_1403276DA, sub_14027B360, sub_140373A10"
        author              = "Pushpendra Bharala"
        date                = "2026-12-10"
        hash                = "b01686b56edaf7bcc384280cb7d0d605a733cbfae25d7ffafcc30706f9cbf550"
        md5                 = "fa2f508c7973b0f5408809c6b892bcf3"
        classification      = "PUP"
        malware_type        = "XMRig_miner"
        confidence          = "97%"
        family_hint         = "XMRig miner (--donate-level, stratum+tcp://, randomx, cryptonight)"
        generalization      = "balanced"
        file_type           = "PE EXE"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "no valid configuration found, try https://mshv1.com/wizard" ascii // URL - sub_1400EF120
        $s2 = "Wallet address and spend key don't match." ascii // suspicious keyword - sub_14008F170
        $s3 = "%PROGRAMFILES%\\NVIDIA Corporation\\NVSMI\\nvml.dll" ascii // executable or script name - sub_1400ED5C0
        $s4 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii // distinctive author string - sub_1402D7840
        $s5 = "!(imattr->iflags & HWLOC_IMATTR_FLAG_CONVENIENCE)" ascii // distinctive author string - sub_1402B2860
        $s6 = "%sbusid=%04x:%02x:%02x.%01x%sid=%04x:%04x%sclass=%04x(%s)%s" ascii // distinctive author string - sub_1402AE790
        $s7 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" ascii // distinctive author string - sub_14005D660
        $s8 = "89TxfrUmqJJcb1V124WsUzA78Xa3UYHt7Bg8RGMhXVeZYPN8cE5CZEk58Y1m23ZMLHN7wYeJ9da5n5MXharEjrm41hSnWHL" ascii // distinctive author string - sub_14010CFC0
        $s9 = "CBA@GFEDKJIHONMLSRQPWVUT[ZYX_^]\\cba`gfedkjihonmlsrqpwvut{zyx" ascii // distinctive author string - sub_1402ED214
        $s10 = "SSL_CTX_use_certificate_chain_file(\"%s\") failed." ascii // distinctive author string - sub_140174EB0

        // ROR-13 hashing loop (API hashing): sub_1403276DA @ 0x140327C9F (39/44 bytes fixed, 1x in sample)
        $c1 = {
            44 31 F7                          // xor edi, r14d
            01 FA                             // add edx, edi
            69 BC 24 ?? ?? ?? ?? B9 00 00 00  // imul edi, [rsp+4F8h+var_340], 0B9h
            C1 E6 10                          // shl esi, 10h
            C1 CA 09                          // ror edx, 9
            03 54 24 ??                       // add edx, [rsp+4F8h+var_4CC]
            0F B7 FF                          // movzx edi, di
            01 FE                             // add esi, edi
            41 8B BF EC 00 00 00              // mov edi, [r15+0ECh]
            41 33 7F 64                       // xor edi, [r15+64h]
            01 F7                             // add edi, esi
        }

        // code injection / in-memory loading: sub_14027B360 @ 0x14027B447 (42/44 bytes fixed, 1x in sample)
        $c2 = {
            66 0F 73 D8 08  // psrldq xmm0, 8
            66 0F D4 D0     // paddq xmm2, xmm0
            66 48 0F 7E D7  // movq rdi, xmm2
            41 39 C2        // cmp r10d, eax
            74 ??           // jz short loc_14027B48D
            89 C2           // mov edx, eax
            48 C1 E2 04     // shl rdx, 4
            41 8B 14 10     // mov edx, [r8+rdx]
            48 01 D7        // add rdi, rdx
            8D 50 01        // lea edx, [rax+1]
            44 39 D2        // cmp edx, r10d
            73 ??           // jnb short loc_14027B48D
            48 C1 E2 04     // shl rdx, 4
        }

        // code injection / in-memory loading: sub_140373A10 @ 0x140373A18 (38/44 bytes fixed, 1x in sample)
        $c3 = {
            56                    // push rsi
            53                    // push rbx
            48 83 EC 40           // sub rsp, 40h
            48 89 D7              // mov rdi, rdx
            48 8B 15 ?? ?? ?? ??  // mov rdx, cs:hObject
            49 89 CD              // mov r13, rcx
            4C 89 C6              // mov rsi, r8
            4C 89 CD              // mov rbp, r9
            48 8B 02              // mov rax, [rdx]
            48 89 44 24 ??        // mov [rsp+78h+var_40], rax
            31 C0                 // xor eax, eax
            48 85 FF              // test rdi, rdi
            74 ??                 // jz short loc_140373A4A
            83 7F 14 01           // cmp dword ptr [rdi+14h], 1
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        pe.is_pe and not pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule HackTool_DefenderRemover_PS2EXE
{
    meta:
        description = "Defender Remover (ionuttbara) packaged with PS2EXE: embedded launcher drops Script_Run.ps1, PowerRun.exe and .reg payloads"
        Author = "Pushpendra Bharala"
        reference_md5 = "D8BB7A05726982C435558362B9583BBC"
        reference_sha256 = "64EA442286170F73A9083B52DED50A2EDF8B0F3708FDCBC8B5855C4183B2CE2F"
        date = "2026-12-14"
    strings:
        $ps2exe1 = "PSRunspace-Host" wide
        $ps2exe2 = "_Launcher.ps1"
        $l1 = "Script_Run_Payload" ascii
        $l2 = "$Files[\"PowerRun.exe\"]" ascii
        $l3 = "$Files[\"Script_Run.ps1\"]" ascii
        $l4 = "Remove_Defender/" ascii
        $vi1 = "Defender Remover" wide
        $vi2 = "ionuttbara" wide
    condition:
        uint16(0) == 0x5A4D and pe.imports("mscoree.dll", "_CorExeMain") and
        ( (1 of ($ps2exe*) and 2 of ($l*)) or (all of ($vi*) and 1 of ($ps2exe*)) )
}

rule HackTool_DefenderRemover_Scripts
{
    meta:
        description = "Defender Remover dropped scripts / reg payloads (on disk or decoded)"
        date = "2026-12-14"
    strings:
        $a1 = "defenderremoverver" ascii nocase
        $a2 = "DefenderRemoverVerify" ascii
        $a3 = "Gallery Inc\\Defender Remover" ascii
        $a4 = "PowerRun.exe\" -ArgumentList \"regedit.exe /s" ascii
        $a5 = "PowerRun cmd.exe /k files_removal.bat" ascii
        $r1 = "[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WinDefend]" ascii
        $r2 = "[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WdFilter]" ascii
        $r3 = "\"VulnerableDriverBlocklistEnable\"=dword:00000000" ascii
        $r4 = "\"SettingsPageVisibility\"=\"hide:windowsdefender;\"" ascii
    condition:
        filesize < 2MB and (2 of ($a*) or 2 of ($r*))
}

rule HackTool_PowerRun_DefenderRemoverCopy
{
    meta:
        description = "PowerRun 1.6 copy shipped in ionuttbara/windows-defender-remover since 2023-09 (git blob a85558626d5e4235c27a17f3675d48634ddf72a0): AutoIt 3.3.6.1 x64 stub, obfuscated AU3 marker, security directory 0x200 off the real WIN_CERTIFICATE so Authenticode fails"
        sample_sha256 = "A6FA768C4964C328C748558627C20C2BA455E589A1B87CFA3911D197DA1688D2"
        Author = "Pushpendra Bharala"
        date = "2026-12-14"
    strings:
        $desc = "PowerRun v1.6" wide
        $au3a = "/AutoIt3ExecuteScript" wide
        $hdr  = { C1 16 5C 5D BB A8 0B FE 0B 8C D4 70 1C EF 67 6D D4 4F 7E EE 72 3D 00 2D }   // custom AU3 header + tag
        $tag  = { D4 4F 7E EE 72 3D 00 2D }
    condition:
        uint16(0) == 0x5A4D and $desc and $au3a and ($hdr or #tag >= 2) and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].virtual_address != 0 and
        uint16(pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].virtual_address + 4) != 0x0200
}

import "pe"

rule MAL_Win64_Loader_DLLSideLoading_F76176B3 : malware loader dll_sideloading
{
    meta:
        description         = "Detects a 64-bit DLL side-loading loader, covering dynamic API resolution, system discovery, and process operations."
        author              = "Pushpendra Bharala"
        date                = "2026-12-15"
        hash                = "f76176b3cccc0cffd80d9c2c8721c14432547ed041c0a60b51fba8cbc94bb7f1"
        md5                 = "65f292a0ff386ec3567fe7c6e2306901"
        classification      = "MALWARE"
        malware_type        = "Loader (DLL side-loading)"
        confidence          = "78%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:

        // dynamic resolution: sub_37BF146A0 @ 0x37BF150C3 (43/44 bytes fixed, 1x in sample)
        $c1 = {
            41 0F B6 50 01  // movzx edx, byte ptr [r8+1]
            48 83 C1 02     // add rcx, 2
            49 83 C0 02     // add r8, 2
            49 83 C1 02     // add r9, 2
            30 E2           // xor dl, ah
            41 32 40 FE     // xor al, [r8-2]
            C1 E2 08        // shl edx, 8
            0F B6 C0        // movzx eax, al
            09 D0           // or eax, edx
            66 41 89 41 FE  // mov [r9-2], ax
            4C 39 D1        // cmp rcx, r10
            75 ??           // jnz short loc_37BF150C0
            45 31 ED        // xor r13d, r13d
        }

        // discovery: StartAddress @ 0x37BF11026 (34/43 bytes fixed, 1x in sample)
        $c2 = {
            66 2E 0F 1F 84 00 ?? ?? ?? ??  // nop word ptr [rax+rax+00000000h]
            31 D2                          // xor edx, edx
            48 8D 0D ?? ?? ?? ??           // lea rcx, EnumFunc
            FF D7                          // call rdi
            B9 64 00 00 00                 // mov ecx, 64h
            FF D6                          // call rsi
            83 EB 01                       // sub ebx, 1
            75 ??                          // jnz short loc_37BF11030
            48 83 C4 20                    // add rsp, 20h
            31 C0                          // xor eax, eax
            5B                             // pop rbx
            5E                             // pop rsi
            5F                             // pop rdi
            C3                             // retn
        }

        // process: sub_37BF11330 @ 0x37BF11400 (38/44 bytes fixed, 1x in sample)
        $c3 = {
            45 0F B7 14 03           // movzx r10d, word ptr [r11+rax]
            66 44 89 14 01           // mov [rcx+rax], r10w
            48 83 C0 02              // add rax, 2
            66 45 85 D2              // test r10w, r10w
            75 ??                    // jnz short loc_37BF11400
            66 0F EF C9              // pxor xmm1, xmm1
            4C 8D 4C 24 ??           // lea r9, [rsp+0EF8h+StartupInfo]
            48 8D 84 24 ?? ?? ?? ??  // lea rax, [rsp+0EF8h+StartupInfo.hStdError]
            4C 89 C9                 // mov rcx, r9
            66 0F 6F C1              // movdqa xmm0, xmm1
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 62KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        2 of ($c*)
}

import "pe"

rule MAL_Win64_RAT_AsyncRAT_DcRAT_BDBA99EA : malware rat ransomware
{
    meta:
        description         = "Detects likely AsyncRAT or DcRAT using patterns for an XOR decryption loop and a ChaCha/Salsa20 constant."
        author              = "Pushpendra Bharala"
        date                = "2026-12-15"
        hash                = "bdba99eaedb60e194858bade1ce184c88ac31aab52efd1198ead6e44b1724824"
        md5                 = "0c1a2ccd89f362f95edc0e1cb60ea56a"
        classification      = "MALWARE"
        malware_type        = "Ransomware \x14 likely AsyncRAT / DcRAT"
        confidence          = "97%"
        family_hint         = "AsyncRAT / DcRAT (asyncclient, masterkey)"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" ascii // distinctive author string - sub_180134A00
        $s2 = "ConvertInterfaceIndexToLuidConvertInterfaceLuidToNameW\\" ascii // distinctive author string - sub_1800B1970
        $s3 = "ConvertInterfaceNameToLuidWConvertInterfaceLuidToIndex" ascii // distinctive author string - sub_1800D3940
        $s4 = "expected return type of startFn to be 'u8', 'noreturn', '!noreturn', 'void', or '!void'" ascii // distinctive author string - sub_18012A450
        $s5 = "Ran out of memory loading debug info, trace may be incomplete" ascii // distinctive author string - sub_1800123E0
        $s6 = "cmd.exe /d /e:ON /v:OFF /c \"" ascii // executable or script name - sub_1800F3A90
        $s7 = "in  ():Failed to read debug info from filesystem, trace may be incomplete" ascii // distinctive author string - sub_18000FB00
        $s8 = "(additional stack frames may have been skipped...)" ascii // distinctive author string - sub_180003570
        $s9 = "additional stack frames skipped due to buffer size limitations...)\n@" ascii // distinctive author string - sub_1800049D0
        $s10 = "index out of bounds: index , len integer overflow" ascii // distinctive author string - sub_1800A61B0

        // XOR decryption loop: sub_1800C57E0 @ 0x1800C60FB (27/40 bytes fixed, 1x in sample)
        $c1 = {
            48 29 C8              // sub rax, rcx
            0F 85 ?? ?? ?? ??     // jnz loc_1800C697B
            EB ??                 // jmp short $+2
            48 8B 85 ?? ?? ?? ??  // mov rax, [rbp+100430h+var_1001F8]
            48 81 C4 B0 04 10 00  // add rsp, 1004B0h
            5D                    // pop rbp
            C3                    // retn
            8B 85 ?? ?? ?? ??     // mov eax, [rbp+100430h+var_10029C]
            D1 E8                 // shr eax, 1
            3D FF 7F 00 00        // cmp eax, 7FFFh
        }

        // ChaCha/Salsa20 'expa' constant: sub_1800D97F0 @ 0x1800D9855 (32/44 bytes fixed, 1x in sample)
        $c2 = {
            48 8D 05 ?? ?? ?? ??  // lea rax, aExpand32ByteK
            48 89 45 ??           // mov [rbp+90h+var_D0], rax
            B0 01                 // mov al, 1
            24 01                 // and al, 1
            88 45 ??              // mov [rbp+90h+var_C5], al
            C7 45 ?? 65 78 70 61  // mov [rbp+90h+var_C4], 61707865h
            48 8D 05 ?? ?? ?? ??  // lea rax, aExpand32ByteK
            48 83 C0 04           // add rax, 4
            48 89 45 ??           // mov [rbp+90h+var_C0], rax
            B0 01                 // mov al, 1
            24 01                 // and al, 1
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 24MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win64_Loader_InMemoryInjection_25BFC364 : malware loader injector
{
    meta:
        description         = "Detects a Windows loader whose code patterns perform code injection and in-memory loading, including desktop visibility manipulation."
        author              = "Pushpendra Bharala"
        date                = "2026-12-15"
        hash                = "25bfc3640f04be385457828ce800c750e85b89a8457887a43e21c83ade7da391"
        md5                 = "829c1186e559b628c30b29ecb6f9ae0a"
        classification      = "MALWARE"
        malware_type        = "Loader / injector (AI-raised)"
        confidence          = "92%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" ascii // distinctive author string - TaskManager_Enable_Disable
        $s2 = "Shell_TrayWnd" ascii // distinctive author string - sub_180002880
        $s3 = "SAS Window class" ascii // distinctive author string - sub_180001AF0
        $s4 = "Program Manager" ascii // distinctive author string - Desktop_Show_Hide
        $s5 = "Kernel32" ascii // distinctive author string - sub_1800012C0
        $s6 = "Button" ascii // distinctive author string - sub_180002C80
        $s7 = "user32" ascii // distinctive author string - sub_180001AF0

        // code injection / in-memory loading: sub_1800022C0 @ 0x180002369 (41/43 bytes fixed, 1x in sample)
        $c1 = {
            48 2B D3                 // sub rdx, rbx
            48 03 D0                 // add rdx, rax
            90                       // nop
            0F B6 03                 // movzx eax, byte ptr [rbx]
            88 04 1A                 // mov [rdx+rbx], al
            48 8D 5B 01              // lea rbx, [rbx+1]
            84 C0                    // test al, al
            75 ??                    // jnz short loc_180002370
            33 D2                    // xor edx, edx
            C7 44 24 ?? 04 00 00 00  // mov [rsp+168h+flProtect], 4
            41 B9 00 10 00 00        // mov r9d, 1000h
            41 B8 04 01 00 00        // mov r8d, 104h
        }

        // code injection / in-memory loading: sub_1800012C0 @ 0x180001337 (32/39 bytes fixed, 1x in sample)
        $c2 = {
            45 33 C0           // xor r8d, r8d
            33 D2              // xor edx, edx
            4C 8B C8           // mov r9, rax
            48 8B CF           // mov rcx, rdi
            33 C0              // xor eax, eax
            48 89 44 24 ??     // mov [rsp+48h+lpThreadId], rax
            89 44 24 ??        // mov [rsp+48h+dwCreationFlags], eax
            48 89 5C 24 ??     // mov [rsp+48h+lpParameter], rbx
            FF 15 ?? ?? ?? ??  // call cs:__imp_CreateRemoteThread
            48 8B D8           // mov rbx, rax
            48 85 C0           // test rax, rax
        }

        // code injection / in-memory loading: Desktop_Show_Hide @ 0x18000276B (31/41 bytes fixed, 1x in sample)
        $c3 = {
            85 C0              // test eax, eax
            75 ??              // jnz short loc_18000277A
            0F B6 43 01        // movzx eax, byte ptr [rbx+1]
            48 FF C3           // inc rbx
            84 C0              // test al, al
            75 ??              // jnz short loc_180002762
            48 8B CB           // mov rcx, rbx
            FF 15 ?? ?? ?? ??  // call cs:__imp_atoi
            83 7C 24 ?? 02     // cmp [rsp+0F8h+VersionInformation.dwPlatformId], 2
            75 ??              // jnz short loc_180002796
            83 7C 24 ?? 04     // cmp [rsp+0F8h+VersionInformation.dwMajorVersion], 4
            75 ??              // jnz short loc_1800027E7
            83 F8 03           // cmp eax, 3
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 54KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 5 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule MAL_Win32_Ransomware_ChaChaSalsa20_F3C88A38 : malware ransomware
{
    meta:
        description         = "Detects a 32-bit Windows ransomware sample with a ChaCha/Salsa20-family constant, runtime diagnostics, and command-shell execution strings."
        author              = "Pushpendra Bharala"
        date                = "2026-12-15"
        hash                = "f3c88a38c098d0b0bc04918bbc9d760d9d11e130e34cc9cc1854eeae018c164a"
        md5                 = "80907c1ed1545578afe63c5f4d789c13"
        classification      = "MALWARE"
        malware_type        = "Ransomware \x14 likely AsyncRAT / DcRAT"
        confidence          = "97%"
        family_hint         = "AsyncRAT / DcRAT (asyncclient, masterkey)"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" ascii // distinctive author string - sub_1012ADE0
        $s2 = "ConvertInterfaceIndexToLuidConvertInterfaceLuidToNameW\\" ascii // distinctive author string - sub_100A9AC0
        $s3 = "ConvertInterfaceNameToLuidWConvertInterfaceLuidToIndex" ascii // distinctive author string - sub_100BAB00
        $s4 = "expected return type of startFn to be 'u8', 'noreturn', '!noreturn', 'void', or '!void'" ascii // distinctive author string - sub_101206E0
        $s5 = "Failed to read debug info from filesystem, trace may be incomplete" ascii // distinctive author string - sub_10010570
        $s6 = "Ran out of memory loading debug info, trace may be incomplete" ascii // distinctive author string - sub_10011440
        $s7 = "cmd.exe /d /e:ON /v:OFF /c \"" ascii // executable or script name - sub_100EB040
        $s8 = "(additional stack frames may have been skipped...)" ascii // distinctive author string - sub_10003430
        $s9 = "additional stack frames skipped due to buffer size limitations...)" ascii // distinctive author string - sub_100049B0
        $s10 = "index out of bounds: index , len integer overflow" ascii // distinctive author string - sub_100A3640

        // ChaCha/Salsa20 'expa' constant: sub_100D2C60 @ 0x100D2D22 (30/43 bytes fixed, 1x in sample)
        $c1 = {
            8B 45 ??              // mov eax, [ebp+var_54]
            89 85 ?? ?? ?? ??     // mov [ebp+var_88], eax
            8B 85 ?? ?? ?? ??     // mov eax, [ebp+var_A4]
            C7 45 ?? 65 78 70 61  // mov [ebp+var_50], 61707865h
            C7 45 ?? 6E 64 20 33  // mov [ebp+var_4C], 3320646Eh
            C7 45 ?? 32 2D 62 79  // mov [ebp+var_48], 79622D32h
            C7 45 ?? 74 65 20 6B  // mov [ebp+var_44], 6B206574h
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        ( 7 of ($s*) and 1 of ($c*) )
}
import "pe"

rule MAL_Win32_Worm_RemovableDriveLauncher_0C3CB782 : malware worm win32
{
    meta:
        description         = "Detects a 32-bit Windows worm using API hashing and dynamic API resolution, with patterns covering its removable-drive launcher behavior."
        author              = "Pushpendra Bharala"
        date                = "2026-12-15"
        hash                = "0c3cb782a4c79a3509c2e7801002f736b5d8ebee465ca4332cb9e904ff347682"
        md5                 = "f5ef8e4db54e9a4a1c120ef38692986f"
        classification      = "MALWARE"
        malware_type        = "Worm (removable-drive launcher)"
        confidence          = "78%"
        generalization      = "balanced"
        file_type           = "PE EXE"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "Client hook allocation failure at file %hs line %d." ascii // suspicious keyword - sub_4F4B80
        $s2 = "Client hook re-allocation failure at file %hs line %d." ascii // suspicious keyword - sub_4F4F80
        $s3 = "Client hook re-allocation failure." ascii // suspicious keyword - sub_4F4F80
        $s4 = "Client hook allocation failure." ascii // suspicious keyword - sub_4F4B80
        $s5 = ":Sun:Sunday:Mon:Monday:Tue:Tuesday:Wed:Wednesday:Thu:Thursday:Fri:Friday:Sat:Saturday" ascii wide // distinctive author string - sub_4B3370
        $s6 = "D:\\a\\_work\\1\\s\\binaries\\x86ret\\inc\\optional" ascii // distinctive author string - sub_4E0B00
        $s7 = "Bad memory block found at 0x%p.\n\nMemory allocated at %hs(%d)." ascii // distinctive author string - sub_4F3230
        $s8 = "Cycle in block list detected while processing block located at 0x%p." ascii // distinctive author string - sub_4F2CD0
        $s9 = "Damage before 0x%p which was allocated by aligned routine" ascii // distinctive author string - sub_4F3A90
        $s10 = "The Block at 0x%p was allocated by aligned routines, use _aligned_realloc()" ascii // distinctive author string - sub_4F4F80

        // API-hashing routine: sub_441D10 @ 0x441D73 (27/35 bytes fixed, 1x in sample)
        $c1 = {
            89 48 08        // mov [eax+8], ecx
            8B 45 ??        // mov eax, [ebp+var_C]
            89 45 ??        // mov [ebp+var_18], eax
            8B 45 ??        // mov eax, [ebp+var_18]
            8B 48 08        // mov ecx, [eax+8]
            51              // push ecx
            68 95 DB D4 DC  // push 0DCD4DB95h
            8B 55 ??        // mov edx, [ebp+var_18]
            8B 02           // mov eax, [edx]
            50              // push eax
            E8 ?? ?? ?? ??  // call sub_441B30
            83 C4 0C        // add esp, 0Ch
        }

        // dynamic resolution: sub_4F7770 @ 0x4F78B2 (29/40 bytes fixed, 1x in sample)
        $c2 = {
            C1 E2 00           // shl edx, 0
            8B 85 ?? ?? ?? ??  // mov eax, [ebp+var_2110]
            C6 04 10 2E        // mov byte ptr [eax+edx], 2Eh
            B9 01 00 00 00     // mov ecx, 1
            D1 E1              // shl ecx, 1
            8B 95 ?? ?? ?? ??  // mov edx, [ebp+var_2110]
            C6 04 0A 2E        // mov byte ptr [edx+ecx], 2Eh
            83 7D ?? 00        // cmp [ebp+arg_10], 0
            74 ??              // jz short loc_4F78EA
            8D 45 ??           // lea eax, [ebp+arg_10]
            50                 // push eax
        }

        // dynamic resolution: sub_4F7DC0 @ 0x4F7F15 (33/44 bytes fixed, 1x in sample)
        $c3 = {
            66 89 0C 02        // mov [edx+eax], cx
            B8 02 00 00 00     // mov eax, 2
            D1 E0              // shl eax, 1
            B9 2E 00 00 00     // mov ecx, 2Eh
            8B 95 ?? ?? ?? ??  // mov edx, [ebp+var_2214]
            66 89 0C 02        // mov [edx+eax], cx
            83 7D ?? 00        // cmp [ebp+arg_10], 0
            74 ??              // jz short loc_4F7F49
            8D 45 ??           // lea eax, [ebp+arg_10]
            50                 // push eax
            E8 ?? ?? ?? ??     // call sub_4031C5
            83 C4 04           // add esp, 4
        }

        // dynamic resolution: sub_4D84E0 @ 0x4D863A (35/44 bytes fixed, 1x in sample)
        $c4 = {
            49                 // dec ecx
            8D 85 ?? ?? ?? ??  // lea eax, [ebp+LibFileName]
            66 39 34 48        // cmp [eax+ecx*2], si
            8D 04 48           // lea eax, [eax+ecx*2]
            0F 85 ?? ?? ?? ??  // jnz loc_4D85AD
            66 83 78 FE 5C     // cmp word ptr [eax-2], 5Ch
            74 ??              // jz short loc_4D865F
            B9 5C 00 00 00     // mov ecx, 5Ch
            66 89 08           // mov [eax], cx
            8B CA              // mov ecx, edx
            8B C1              // mov eax, ecx
            F7 D0              // not eax
            83 F8 12           // cmp eax, 12h
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 6MB and
        pe.is_pe and not pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
import "pe"

rule MAL_Win64_Sideload_Loader_FakeGsdll64
{
    meta:
        description = "Obfuscated x64 sideloading shellcode loader posing as Ghostscript gsdll64.dll: host-locked, hijacks stack return addresses, decrypts payload staged in registry (Software\\<x>\\<y>\\FS), %ProgramData%\\B1D3310B or a numeric file next to the DLL"
        author      = "Pushpendra Bharala"
        date        = "2026-12-16"
        hash_sha256 = "AE79487397B2EF5494845FFC7565BA6E7A2808A90870A4476DF502DC2B607EE7"
        hash_md5    = "E76BFF3C2C9523693BD6710AB7F3097B"

    strings:
        // payload decryption keystream  k = k*0xA9EC919D + 0x6352327F ; key = seed ^ 0x18524F27
        $k_mul   = { 9D 91 EC A9 }
        $k_add   = { 7F 32 52 63 }
        $k_xor   = { 27 4F 52 18 }
        // payload trailer marker
        $trailer = { 73 A9 56 7F }
        // registry value-name generator  %08X(off*0x3DCF1E2D + 0x2BD62789)
        $v_mul   = { 2D 1E CF 3D }
        $v_add   = { 89 27 D6 2B }
        // numeric payload file name  (seed*0xCC0BF18F + 0xBA12FAEB) % 99999999
        $f_mul   = { 8F F1 0B CC }
        $f_add   = { EB FA 12 BA }
        // %ALLUSERSPROFILE%\B1D3310B
        $pd      = { 0B 31 D3 B1 }
        // string-decryption LCG
        $s_mul   = { 1D 18 0A 35 }
        $s_add   = { 4F DE 3E 2E }
        // API-hash seed and hashes (LdrGetDllHandle, VirtualQuery)
        $h_seed  = { E3 77 B0 B5 }
        $h_ldr   = { C9 3F F7 EC }
        $h_vq    = { D8 72 22 56 }
        // host fingerprint 0x20F88348 at host+0x1A4C, split into XOR pairs
        $hf_a    = { 15 B3 E6 78 }
        $hf_b    = { 5D 30 1E 58 }
        $ho_a    = { DD 1B FB B1 }
        $ho_b    = { 91 01 FB B1 }
        // fake gsdll64 (real one exports gsapi_*)
        $pdb     = "gsdll64.pdb" ascii nocase

    condition:
        uint16(0) == 0x5A4D
        and pe.machine == pe.MACHINE_AMD64
        and pe.characteristics & pe.DLL
        and filesize < 2MB
        and pe.number_of_exports == 0
        and (
            ( $k_mul and $k_add and $k_xor )
            or 10 of ($k_*, $trailer, $v_*, $f_*, $pd, $s_*, $h_*, $hf_*, $ho_*)
            or ( $pdb and 6 of ($k_*, $trailer, $v_*, $f_*, $pd, $s_*, $h_*, $hf_*, $ho_*) )
        )
}
import "pe"

rule MAL_Win64_IIS_module_SEO_cloaking_AI_raised_83A169F0 : malware iis_module_seo_cloaking
{
    meta:
        description         = "Detects c/c++ IIS module / SEO cloaking (AI-raised) sample 872A951744277C2EB94EC8E157B1D560.fil via author strings and patterns from sub_1800209E0, sub_180043E50, sub_1800552D0, sub_180049DFC"
        author              = "Pushpendra Bharala"
        date                = "2026-12-16"
        hash                = "83a169f05934afb40a78bf05512e6cd12b790f9dfa9ec7c7a1725bb61fd0c8ae"
        md5                 = "872a951744277c2eb94ec8e157b1d560"
        classification      = "MALWARE"
        malware_type        = "IIS module / SEO cloaking (AI-raised)"
        confidence          = "80%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">" ascii // URL - sub_180037800
        $s2 = "User-Agent, Accept-Language, Referer" ascii // suspicious keyword - sub_180037220
        $s3 = "CHttpModule::OnPostPreExecuteRequestHandler" ascii // distinctive author string - sub_18000EAD0
        $s4 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ascii // distinctive author string - sub_180037800
        $s5 = "CHttpModule::OnCustomRequestNotification" ascii // distinctive author string - sub_18000E750
        $s6 = "CHttpModule::OnPostExecuteRequestHandler" ascii // distinctive author string - sub_18000EA10
        $s7 = "https://" ascii // URL - sub_180034BD0
        $s8 = "CHttpModule::OnPreExecuteRequestHandler" ascii // distinctive author string - sub_18000EBD0
        $s9 = "CHttpModule::OnPostAcquireRequestState" ascii // distinctive author string - sub_18000E8D0
        $s10 = "CHttpModule::OnPostAuthenticateRequest" ascii // distinctive author string - sub_18000E910

        // MurmurHash2 constant: sub_1800209E0 @ 0x180020CCB (30/39 bytes fixed, 1x in sample)
        $c1 = {
            48 83 7A 18 0F        // cmp qword ptr [rdx+18h], 0Fh
            76 ??                 // jbe short loc_180020CD5
            48 8B 12              // mov rdx, [rdx]
            49 8B CC              // mov rcx, r12
            E8 ?? ?? ?? ??        // call sub_1800113C0
            48 8B DE              // mov rbx, rsi
            48 81 F3 95 E9 D1 5B  // xor rbx, 5BD1E995h
            E8 ?? ?? ?? ??        // call sub_180021190
            48 8B D0              // mov rdx, rax
            4C 8B C3              // mov r8, rbx
        }

        // dynamic resolution: sub_180043E50 @ 0x180043E7D (19/31 bytes fixed, 1x in sample)
        $c2 = {
            48 8B CB              // mov rcx, rbx
            48 89 05 ?? ?? ?? ??  // mov cs:qword_1800D0000, rax
            FF 15 ?? ?? ?? ??     // call cs:GetProcAddress
            48 89 05 ?? ?? ?? ??  // mov cs:qword_1800D0008, rax
            33 C0                 // xor eax, eax
            48 83 C4 20           // add rsp, 20h
            5B                    // pop rbx
            C3                    // retn
        }

        // dynamic resolution: sub_1800552D0 @ 0x180055437 (40/43 bytes fixed, 1x in sample)
        $c3 = {
            48 8B 5C 24 ??           // mov rbx, [rsp+48h+arg_0]
            48 8B 74 24 ??           // mov rsi, [rsp+48h+arg_18]
            48 83 C4 20              // add rsp, 20h
            41 5F                    // pop r15
            41 5E                    // pop r14
            41 5D                    // pop r13
            41 5C                    // pop r12
            5F                       // pop rdi
            C3                       // retn
            48 8B C3                 // mov rax, rbx
            49 87 84 FD E0 0C 0D 00  // xchg rax, rva qword_1800D0CE0[r13+rdi*8]
            48 85 C0                 // test rax, rax
            74 ??                    // jz short loc_180055468
            48 8B CB                 // mov rcx, rbx
        }

        // dynamic resolution: sub_180049DFC @ 0x180049E0E (40/44 bytes fixed, 1x in sample)
        $c4 = {
            41 55                    // push r13
            41 56                    // push r14
            41 57                    // push r15
            48 83 EC 20              // sub rsp, 20h
            8B F9                    // mov edi, ecx
            4C 8D 3D ?? ?? ?? ??     // lea r15, cs:180000000h
            49 83 CE FF              // or r14, 0FFFFFFFFFFFFFFFFh
            4D 8B E1                 // mov r12, r9
            49 8B E8                 // mov rbp, r8
            4C 8B EA                 // mov r13, rdx
            49 8B 84 FF 98 08 0D 00  // mov rax, rva qword_1800D0898[r15+rdi*8]
            90                       // nop
            49 3B C6                 // cmp rax, r14
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 2MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
import "pe"

rule MAL_Win32_Evasive_loader_backdoor_API_hashing_anti_9BB6BD83 : malware evasive_loader_backdoor
{
    meta:
        description         = "Detects c/c++ Evasive loader / backdoor (API hashing, anti-analysis) \x14 likely Winos4.0 / ValleyRAT (Silver Fox) sample 08BF8C332857E179E5FB8AE101B11ED8.fil via author strings and patterns from sub_1009E11E, sub_1007BA5F, sub_100138E0, sub_1"
        author              = "Pushpendra Bharala"
        date                = "2026-12-17"
        hash                = "9bb6bd8302656a1980aac0c431412af548f139232e53243275b83fb5fd0d7ed2"
        md5                 = "08bf8c332857e179e5fb8ae101b11ed8"
        classification      = "MALWARE"
        malware_type        = "Evasive loader / backdoor (API hashing, anti-analysis) \x14 likely Winos4.0 / ValleyRAT (Silver Fox)"
        confidence          = "97%"
        family_hint         = "Winos4.0 / ValleyRAT (Silver Fox) (facai2024, ipdates_i4, carqsessiont, cmanager)"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "IsolationAware function called after IsolationAwareCleanup" ascii // distinctive author string - sub_10014953
        $s2 = "map/set<T> too long" ascii // distinctive author string - sub_100093A0
        $s3 = "vector<T> too long" ascii // distinctive author string - sub_100082D0
        $s4 = "SHGetKnownFolderPath" ascii // distinctive author string - sub_10020C52
        $s5 = "DWriteCreateFactory" ascii // distinctive author string - sub_1002065E
        $s6 = "invalid string position" ascii // distinctive author string - sub_100086F0
        $s7 = "Invalid hex string length" ascii // distinctive author string - sub_100141D0
        $s8 = "Unknown exception" ascii // distinctive author string - sub_100147E0
        $s9 = "string too long" ascii // distinctive author string - sub_100085F0
        $s10 = "bad allocation" ascii // distinctive author string - sub_10028E65

        // XOR decryption loop (key 0xB8): sub_1009E11E @ 0x100884DB (32/36 bytes fixed, 1x in sample)
        $c1 = {
            58                    // pop eax
            F7 D9                 // neg ecx
            0F C9                 // bswap ecx
            81 F1 B8 4C 89 2B     // xor ecx, 2B894CB8h
            0F C1 D0              // xadd eax, edx
            33 D9                 // xor ebx, ecx
            50                    // push eax
            FE C2                 // inc dl
            F7 D0                 // not eax
            03 E9                 // add ebp, ecx
            66 0B D2              // or dx, dx
            8B 94 17 ?? ?? ?? ??  // mov edx, [edi+edx-23A00001h]
            0F 90 C0              // seto al
        }

        // XOR decryption loop (key 0xA): sub_1007BA5F @ 0x1019906C (23/39 bytes fixed, 1x in sample)
        $c2 = {
            81 DA 93 52 3C 70        // sbb edx, 703C5293h
            80 84 04 ?? ?? ?? ?? A1  // add byte ptr [esp+eax+4+var_2C1D05+3], 0A1h
            30 A4 04 ?? ?? ?? ??     // xor byte ptr [esp+eax+4+var_2C1D05+1], ah
            66 89 8C 05 ?? ?? ?? ??  // mov [ebp+eax-2C1D01h], cx
            59                       // pop ecx
            0F 89 ?? ?? ?? ??        // jns loc_10109046
            0F B6 D1                 // movzx edx, cl
        }

        // dynamic resolution: sub_100138E0 @ 0x100138FE (36/44 bytes fixed, 1x in sample)
        $c3 = {
            57                    // push edi
            68 00 08 00 00        // push 800h
            6A 00                 // push 0
            50                    // push eax
            89 95 ?? ?? ?? ??     // mov [ebp+lpBuffer], edx
            8B F9                 // mov edi, ecx
            C7 45 ?? 56 69 72 74  // mov dword ptr [ebp+ProcName], 74726956h
            C7 45 ?? 75 61 6C 41  // mov [ebp+var_10], 416C6175h
            C7 45 ?? 6C 6C 6F 63  // mov [ebp+var_C], 636F6C6Ch
            66 C7 45 ?? 45 78     // mov [ebp+var_8], 7845h
        }

        // dynamic resolution: sub_10019E1B @ 0x10019ED1 (24/39 bytes fixed, 1x in sample)
        $c4 = {
            83 C4 0C           // add esp, 0Ch
            85 C0              // test eax, eax
            75 ??              // jnz short loc_10019EE6
            8D 85 ?? ?? ?? ??  // lea eax, [ebp+Buffer]
            50                 // push eax
            E8 ?? ?? ?? ??     // call sub_1001E221
            EB ??              // jmp short loc_10019EE8
            33 C0              // xor eax, eax
            8B 4D ??           // mov ecx, [ebp+var_4]
            5F                 // pop edi
            33 CD              // xor ecx, ebp
            5E                 // pop esi
            E8 ?? ?? ?? ??     // call @__security_check_cookie@4
            8B E5              // mov esp, ebp
            5D                 // pop ebp
            C3                 // retn
        }

        // dynamic resolution: sub_10013770 @ 0x100137B6 (31/44 bytes fixed, 1x in sample)
        $c5 = {
            66 89 85 ?? ?? ?? ??  // mov [ebp+var_828], ax
            88 45 ??              // mov [ebp+var_6], al
            8D 85 ?? ?? ?? ??     // lea eax, [ebp+String1]
            50                    // push eax
            C7 45 ?? 43 72 65 61  // mov dword ptr [ebp+ProcName], 61657243h
            C7 45 ?? 74 65 50 72  // mov [ebp+var_10], 72506574h
            C7 45 ?? 6F 63 65 73  // mov [ebp+var_C], 7365636Fh
            66 C7 45 ?? 73 41     // mov [ebp+var_8], 4173h
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 4MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
import "pe"

rule MAL_Win64_VersionProxy_Sideload_Loader
{
    meta:
        description = "x64 MinGW sideloading DLL that proxies version.dll exports (GetFileVersionInfo*/VerQueryValue*) plus odd exports CurrentIP / ConstructPartialMsgVW / WdsSetupLogMessageW. Uses WinHTTP download, PPID spoofing (ProcThreadAttributeList), SYSTEM session checks. Internal names masquerade as propsys/devrtl/ntmarta/drvstore/xmllite/profapi.dll"
        author = "Pushpendra Bharala"
        date = "2026-12-17"
        imphash = "dd2b8d7f4260079b8cac4a3780a4f7c6"
        sample_count = "13"
        hash1 = "16AB70962F40C1E909499B55867C4E37"
        hash2 = "19542F8BA139E048C923BA779C4308B7"
        hash3 = "1A862363518DA24AF127B04D1926E833"
        hash4 = "4473415E1C47DA52B1875134C1097215"
        hash5 = "4DB7A8B9374A3D2E1EA2808246F9C678"
        hash6 = "5912B592799592DD86749EDF303767CD"
        hash7 = "5C65CE395706BBE034E6A3BB01899417"
        hash8 = "707A049D57DC4A05841F028C48A5A8E3"
        hash9 = "7A8C6D27253405C86FFE55F380B800B6"
        hash10 = "9CAB44878FF413BE0C80838021B3F991"
        hash11 = "C1220DF39CDC1E6414425927B7CFAEB0"
        hash12 = "C2D3692498E6649B5B0C831CF2F513D3"
        hash13 = "D4F25D942A257567F6D85DADD532ABA2"

    strings:
        // exports unusual for a version.dll proxy
        $exp1 = "CurrentIP" ascii fullword
        $exp2 = "ConstructPartialMsgVW" ascii fullword
        $exp3 = "WdsSetupLogMessageW" ascii fullword
        $exp4 = "GetFileVersionInfoSizeExW" ascii fullword
        $exp5 = "WinVerifyTrust" ascii fullword

        $s_sys   = "S-1-5-18" ascii
        $s_mingw = "Mingw-w64 runtime failure:" ascii

        // 32-byte XOR compare loop (key/hash check):
        // mov dl,[rsi+rax]; xor dl,[rdi+rax]; inc rax; or r8d,edx; cmp rax,20h; jne
        $c_xorcmp = { 31 C0 8A 14 06 32 14 07 48 FF C0 41 09 D0 48 83 F8 20 75 EE BA 20 00 00 00 }

        // WinHttpSetTimeouts-style option block: 10000 / 12000 / 15000 / 20000 ms
        $c_timeouts = { C7 84 24 ?? ?? 00 00 10 27 00 00 C7 84 24 ?? ?? 00 00 E0 2E 00 00 C7 84 24 ?? ?? 00 00 98 3A 00 00 C7 84 24 ?? ?? 00 00 20 4E 00 00 }

        // path parser: checks char at +0x0E for '\' or '/', length cap 0x103
        $c_path = { 8A 46 0E 3C 5C 0F 94 C2 3C 2F 0F 94 C1 08 CA 75 ?? 84 C0 75 ?? 48 89 F0 48 29 E8 48 8D 48 0E 48 81 F9 03 01 00 00 }

        // string scan with two compares (lengths 0x0D and 0x08)
        $c_scan = { 80 3B 00 74 ?? 41 B8 0D 00 00 00 48 89 FA 48 89 D9 FF D5 85 C0 75 ?? B8 01 00 00 00 EB ?? 41 B8 08 00 00 00 48 89 F2 48 89 D9 FF D5 }

    condition:
        uint16(0) == 0x5A4D
        and pe.is_pe and pe.machine == pe.MACHINE_AMD64
        and pe.characteristics & pe.DLL
        and filesize < 500KB
        and (
            pe.imphash() == "dd2b8d7f4260079b8cac4a3780a4f7c6"
            or ( 2 of ($c_*) )
            or (
                pe.exports("GetFileVersionInfoW") and pe.exports("VerQueryValueW")
                and pe.exports("CurrentIP") and pe.exports("ConstructPartialMsgVW")
                and $s_mingw
            )
            or ( 4 of ($exp*) and $s_sys and 1 of ($c_*) )
        )
}

import "pe"

rule MAL_Trojanized_Mso20SkypeWin32_ModuleStomp_Loader_5E999183
{
    meta:
        description = "Trojanized Mso20SkypeWin32.dll (Office 2016 component): entry-point JMP hijack, shift-add API hashing, time-burn loop, reads resourceio69.xml and module-stomps payload"
        author      = "Pushpendra Bharala"
        date        = "2026-12-17"
        hash_md5    = "5E999183FECCA61C164969EF833043F0"
        hash_sha256 = "EE2729713EB239DADE19D759AB5419B5B697C23DDD79985737215BD9C2697FE5"
        verdict     = "MALWARE - side-loading loader"
        mitre       = "T1574.002, T1027.007, T1497.003, T1055"

    strings:
        // entry RVA 0x540e0: JMP 0x180007ff0 (sample-specific patch)
        $entry_jmp  = { E9 0B 3F FB FF }

        // loader file names
        $f_payload  = "resourceio69.xml" wide
        $f_next     = "stack_sync.yaml" ascii

        // original Office PDB retained
        $pdb        = "mso20skypewin32.pdb" ascii nocase

        // loader config: hash seed + API hashes (h = 2*h + c)
        $seed       = { 1E 45 98 31 }          // 0x3198451e
        $h_valloc   = { A1 F6 57 84 }          // VirtualAlloc
        $h_search   = { BF D0 2B C2 }          // SearchPathW
        $h_cfile    = { 99 A9 2B C2 }          // CreateFileW

        // time-burn anti-sandbox loop constants (FUN_180007db0)
        $tb1        = { BF 60 FB 54 }          // 0x54fb60bf
        $tb2        = { E6 DA 16 00 }          // 0x16dae6
        $tb3        = { F3 C5 48 24 }          // 0x2448c5f3
        $tb4        = { 08 0B 79 44 }          // 0x44790b08

    condition:
        uint16(0) == 0x5A4D
        and pe.is_pe
        and (pe.characteristics & pe.DLL)
        and filesize < 2MB
        and (
              ( $entry_jmp at pe.entry_point and $pdb and pe.number_of_signatures == 0 )
           or ( any of ($f_*) and $seed and 2 of ($h_*) )
           or ( 3 of ($tb*) and $seed )
        )
}

import "pe"

rule MAL_Trojanized_TenioDL_core_ShellcodeLoader_7D7402FF
{
    meta:
        description = "Trojanized Tencent TenioDL_core.dll (signature HashMismatch): TenioDL_Initialize replaced by PEB-walk/seeded-FNV1a loader; stages to %APPDATA%\\unserviced, CMSTPLUA UAC bypass, decrypts medaillon.fh (ChaCha12 variant) and runs it via EnumSystemLocalesA"
        author      = "Pushpendra Bharala"
        date        = "2026-12-17"
        hash_md5    = "7D7402FFF2A2BD7D625D427BD381EBF6"
        hash_sha256 = "1A4C97C4F6933FB01294F2A3DC702B7EEB8C6EC74A8855433A71BBB8EE422226"
        verdict     = "MALWARE - side-loading shellcode loader"
        mitre       = "T1574.002, T1548.002, T1027.007, T1074.001, T1106"

    strings:
        $exp_init  = "?TenioDL_Initialize@@YAHXZ" ascii
        $pdb       = "TenioDL_core.pdb" ascii nocase

        // FNV-1a prime used by the per-call-seeded hash
        $fnv       = { 93 01 00 01 }

        // seed / target constants (each resolved offline)
        $s_gmfn    = { F0 4F AC C2 }   // seed  -> GetModuleFileNameA
        $t_gmfn    = { 88 AF FE C7 }   // target GetModuleFileNameA
        $t_vprot   = { EA 28 2A B2 }   // VirtualProtect
        $t_esl     = { 89 CC D5 DC }   // EnumSystemLocalesA
        $t_vfree   = { 39 D6 22 E7 }   // VirtualFree
        $t_copy    = { C1 AB B6 EA }   // CopyFileA
        $t_cproc   = { 8B 61 EA 5F }   // CreateProcessA

        // ICMLuaUtil IID {6EDD6D74-C007-4E75-...} pushed as immediates
        $iid1      = { 74 6D DD 6E }
        $iid2      = { 07 C0 75 4E }

    condition:
        uint16(0) == 0x5A4D
        and pe.is_pe
        and pe.machine == pe.MACHINE_AMD64
        and (pe.characteristics & pe.DLL)
        and filesize < 2MB
        and ( $exp_init or $pdb )
        and $fnv
        and 4 of ($s_*, $t_*)
        and all of ($iid*)
}

import "pe"

rule MAL_SideLoad_CopilotEdgeEnCrashRep_Build_DDAA1456_917019B6
{
    meta:
        description = "Multi-host side-load DLL (EnCrashRep*/MicrosoftEdgeUpdate/Copilot exports), RC4 hex string table, UAC bypass + AV checks; build ID DDAA1456C531E2E2658"
        author      = "Pushpendra Bharala"
        date        = "2026-12-17"
        hash_md5    = "917019B6AC7E186360490C4C347B322D"
        hash_sha256 = "01C9A777E90387FCE72ED559CFD84AF297FEB2C103C3E31363C9FC699427387C"
        verdict     = "MALWARE - side-loading loader/dropper"
        mitre       = "T1574.002, T1548.002, T1218.011, T1105, T1518.001"

    strings:
        // sample-specific builder artefacts
        $build_id   = "DDAA1456C531E2E2658" wide
        $cfg_blob   = "921C8EB216932A03BD86A0B0113218E4" wide

        // family-constant artefacts
        $rc4_key    = "AB2E4C78F3CA9A79BE1BB448B76E80DEBB382858" wide
        $tpl_drop   = "%sCopilotUndockedHost_X64_159.0.%s.%s.exe" wide
        $tpl_curl   = "\"%s\\curl.exe\" %s \"%s\" \"%s\"" wide
        $tpl_rundll = ",_MicrosoftEdgeUpdateCore@16 \"%s\"" wide
        // RC4(hex) of "Elevation:Administrator!new:{3E5FC7F9-...}" (prefix)
        $ct_elev    = "DFDDE020D64F388348949E9947B55943F075EB52" wide
        // RC4(hex) of "SOFTWARE\CLASSES\MS-SETTINGS\SHELL\OPEN\COMMAND" (prefix)
        $ct_msset   = "C9FEC302E07A03A97AED93BC798F7279DF4CCA1E" wide
        // added section name ".添加..." (truncated UTF-8)
        $sec_name   = { 2E E6 B7 BB E5 8A A0 E5 }

    condition:
        uint16(0) == 0x5A4D
        and pe.is_pe
        and pe.machine == pe.MACHINE_I386
        and (pe.characteristics & pe.DLL)
        and filesize < 6MB
        and pe.exports("_MicrosoftEdgeUpdateCore@16")
        and $build_id
        and ( $cfg_blob or $rc4_key )
        and 3 of ($tpl_*, $ct_*, $sec_name)
}

import "pe"

rule MAL_SideLoad_CopilotEdgeEnCrashRep_Build_7C366C5B_FC928368
{
    meta:
        description = "Multi-host side-load DLL (EnCrashRep*/MicrosoftEdgeUpdate/Copilot exports), RC4 hex string table, UAC bypass + AV checks; build ID 7C366C5B6A2C43888C8"
        author      = "Pushpendra Bharala"
        date        = "2026-12-17"
        hash_md5    = "FC928368FB30FB87C6DF4C63C7E38397"
        hash_sha256 = "33C6F41089F59B7F87E11140E9AE57D38F28FDED48707EB55CD2E176CB5AD406"
        verdict     = "MALWARE - side-loading loader/dropper"
        mitre       = "T1574.002, T1548.002, T1218.011, T1105, T1518.001"

    strings:
        // sample-specific builder artefacts
        $build_id   = "7C366C5B6A2C43888C8" wide
        $cfg_blob   = "89BDADB701EAE442174ED4DB27B64A89" wide

        // family-constant artefacts
        $rc4_key    = "AB2E4C78F3CA9A79BE1BB448B76E80DEBB382858" wide
        $tpl_drop   = "%sCopilotUndockedHost_X64_159.0.%s.%s.exe" wide
        $tpl_curl   = "\"%s\\curl.exe\" %s \"%s\" \"%s\"" wide
        $tpl_rundll = ",_MicrosoftEdgeUpdateCore@16 \"%s\"" wide
        $ct_elev    = "DFDDE020D64F388348949E9947B55943F075EB52" wide
        $ct_msset   = "C9FEC302E07A03A97AED93BC798F7279DF4CCA1E" wide
        $sec_name   = { 2E E6 B7 BB E5 8A A0 E5 }

    condition:
        uint16(0) == 0x5A4D
        and pe.is_pe
        and pe.machine == pe.MACHINE_I386
        and (pe.characteristics & pe.DLL)
        and filesize < 6MB
        and pe.exports("_MicrosoftEdgeUpdateCore@16")
        and $build_id
        and ( $cfg_blob or $rc4_key )
        and 3 of ($tpl_*, $ct_*, $sec_name)
}
import "pe"

rule MAL_Win64_Evasive_loader_backdoor_API_hashing_anti_D971D5EA : malware evasive_loader_backdoor
{
    meta:
        description         = "Detects c/c++ Evasive loader / backdoor (API hashing, anti-analysis) sample CFCA4BC12C6A24C98DA72FB565BA0FC4 via author strings and patterns from sub_18003DB5A, sub_18003D690, sub_180036ED4, sub_18001CB70, sub_18003D7F0"
        author              = "Pushpendra Bharala"
        date                = "2026-12-18"
        hash                = "d971d5eae6443e601e1d8f3bd1dce8e82e2810ce80c6211f27af95a8b0fd8808"
        md5                 = "cfca4bc12c6a24c98da72fb565ba0fc4"
        classification      = "MALWARE"
        malware_type        = "Evasive loader / backdoor (API hashing, anti-analysis)"
        confidence          = "78%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: invalid - file modified after signing - digest mismatch (TRUST_E_BAD_DIGEST)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "SetTaskSpeed(%s):HttpMaxSpeed:%d,P2PMaxSpeed:%d,TotalMinSpeed:%d,UploadMaxPercent:%d,UploadMaxSpeed:%d" ascii // distinctive author string - sub_180045480
        $s2 = "UpdateGlobalSpeed(WorkMode:%d):HttpMaxSpeed:%d,P2PMaxSpeed:%d,TotalMinSpeed:%d,UploadMaxPercent:%d,UploadMaxSpeed:%d" ascii // distinctive author string - sub_1800451F0
        $s3 = "OnSetTimeOutRequest(%s) ConnTimeOut:%u, RecvTimeOut:%u" ascii // distinctive author string - sub_180045840
        $s4 = "OnGetTaskInfoRequest(%s) Filesize:%u DownloadSize:%u TaskStatus:%u" ascii // distinctive author string - sub_180045D90
        $s5 = "OnIdle %s Filesize:%u DownloadSize:%u TaskStatus:%u TaskSpeed[%u,%u]:%u" ascii // distinctive author string - sub_180045FE0
        $s6 = "Set log file pointer at end fail , error id = %d !" ascii wide // distinctive author string - sub_1800033E0
        $s7 = "url :%s complete but not found in MapTask hashcode : %u" ascii // distinctive author string - sub_180043900
        $s8 = "_StartTask: RefCount == %d RealOpen == %d %s" ascii // distinctive author string - sub_180042300
        $s9 = "OnSetTaskSpeedRequest(%s) Speed:%u" ascii // distinctive author string - sub_1800456E0
        $s10 = "UserSetSpeedLimit type:%u speed:%u" ascii // distinctive author string - sub_1800474D0

        // XOR decryption loop: sub_18003DB5A @ 0x18003DD87 (23/36 bytes fixed, 1x in sample)
        $c1 = {
            C6 85 ?? ?? ?? ?? AA        // mov byte ptr [rbp+0A0h+arg_0], 0AAh
            49 8B CC                    // mov rcx, r12
            66 0F 1F 84 00 ?? ?? ?? ??  // nop word ptr [rax+rax+00000000h]
            0F B6 85 ?? ?? ?? ??        // movzx eax, byte ptr [rbp+0A0h+arg_0]
            30 44 0D ??                 // xor byte ptr [rbp+rcx+0A0h+var_110], al
            48 FF C1                    // inc rcx
            48 3B CB                    // cmp rcx, rbx
        }

        // XOR decryption loop: sub_18003D690 @ 0x18003D6AF (36/37 bytes fixed, 1x in sample)
        $c2 = {
            83 CA 20              // or edx, 20h
            41 80 F8 19           // cmp r8b, 19h
            45 0F B6 41 FF        // movzx r8d, byte ptr [r9-1]
            0F 47 D1              // cmova edx, ecx
            41 33 D2              // xor edx, r10d
            44 69 D2 93 01 00 01  // imul r10d, edx, 1000193h
            45 84 C0              // test r8b, r8b
            75 ??                 // jnz short loc_18003D6A1
            41 81 FA 54 EE E9 19  // cmp r10d, 19E9EE54h
        }

        // dynamic resolution: sub_180036ED4 @ 0x18003709A (40/44 bytes fixed, 1x in sample)
        $c3 = {
            48 85 C0        // test rax, rax
            74 ??           // jz short loc_1800370AF
            44 8B CD        // mov r9d, ebp
            4D 8B C5        // mov r8, r13
            49 8B D6        // mov rdx, r14
            48 8B CB        // mov rcx, rbx
            FF D0           // call rax
            EB ??           // jmp short loc_1800370B1
            33 C0           // xor eax, eax
            48 8B 5C 24 ??  // mov rbx, [rsp+68h+arg_0]
            48 8B 6C 24 ??  // mov rbp, [rsp+68h+arg_8]
            48 83 C4 40     // add rsp, 40h
            41 5E           // pop r14
            41 5D           // pop r13
            41 5C           // pop r12
            5F              // pop rdi
        }

        // dynamic resolution: sub_18001CB70 @ 0x18001CBE5 (33/42 bytes fixed, 1x in sample)
        $c4 = {
            4C 8B D8        // mov r11, rax
            48 8B 44 24 ??  // mov rax, [rsp+38h+arg_0]
            4C 89 18        // mov [rax], r11
            48 8B 44 24 ??  // mov rax, [rsp+38h+arg_0]
            48 83 38 00     // cmp qword ptr [rax], 0
            75 ??           // jnz short loc_18001CC05
            48 8B 4C 24 ??  // mov rcx, [rsp+38h+arg_0]
            E8 ?? ?? ?? ??  // call sub_18001CC30
            48 8B 44 24 ??  // mov rax, [rsp+38h+arg_0]
            48 83 78 08 00  // cmp qword ptr [rax+8], 0
        }

        // dynamic resolution: sub_18003D7F0 @ 0x18003D823 (43/44 bytes fixed, 1x in sample)
        $c5 = {
            41 BA 90 E8 0D EA  // mov r10d, 0EA0DE890h
            4A 8D 0C 9B        // lea rcx, [rbx+r11*4]
            8B 14 29           // mov edx, [rcx+rbp]
            44 0F B6 04 1A     // movzx r8d, byte ptr [rdx+rbx]
            4C 8D 4A 01        // lea r9, [rdx+1]
            4C 03 CB           // add r9, rbx
            45 84 C0           // test r8b, r8b
            74 ??              // jz short loc_18003D876
            41 0F BE C8        // movsx ecx, r8b
            4D 8D 49 01        // lea r9, [r9+1]
            41 80 E8 41        // sub r8b, 41h
            8B D1              // mov edx, ecx
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 896KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
import "pe"

rule WSBank_Profiler_Variant
{
    meta:
        description = "WSBank-family .NET profiler: browser history/cookie scan for bank domains + WhatsApp last-wid harvesting + geo-IP + JSON exfil. Built to survive changes to C2, renaming and bank list"
        author      = "Pushpendra Bharala"
        date        = "2026-12-18"
        reference   = "c56ee4790876422cbb98f0ec5ea01ba0238ce8d93f4b3128649c1cab9728dc0c"
        family      = "WSBank"

    strings:
        // #Strings heap: type / method / field names (ASCII)
        $m1 = "ScanLastWid" ascii
        $m2 = "DetectWhatsApp" ascii
        $m3 = "GetIpAndRegion" ascii
        $m4 = "ScanFirefoxCookies" ascii
        $m5 = "ScanAllBrowsers" ascii
        $m6 = "CopyFileShared" ascii
        $m7 = "ChromeBrowsersFor" ascii
        $m8 = "GeoFromJson" ascii
        $m9 = "WSBank" ascii fullword

        // #US heap: literals (UTF-16)
        $wa1 = "last-wid" wide
        $wa2 = "EBWebView" wide
        $wa3 = "whatsapp" wide

        $sq1 = "SELECT url, visit_count FROM urls" wide
        $sq2 = "SELECT host_key FROM cookies" wide
        $sq3 = "SELECT url, visit_count FROM moz_places" wide
        $sq4 = "SELECT host FROM moz_cookies" wide

        $geo1 = "ip-api.com/json/?lang=zh" wide
        $geo2 = "ipwho.is/?lang=zh" wide
        $geo3 = "ipinfo.io/json" wide
        $geo4 = "api.ipify.org" wide

        $js1 = "{\"computer\":\"" wide
        $js2 = "\"whatsapp\":\"" wide
        $js3 = "\"records\":[" wide
        $js4 = "{\"browser\":\"" wide
        $js5 = "\"bank\":\"" wide

        $tmp  = "wsbank_" wide nocase
        $sql3 = "winsqlite3.dll" ascii wide

        // Malaysian bank domains (target list)
        $b1 = "maybank2u.com.my" wide
        $b2 = "cimbclicks.com.my" wide
        $b3 = "pbebank.com" wide
        $b4 = "rhbgroup.com" wide
        $b5 = "hongleongconnect.com.my" wide
        $b6 = "ambank.com.my" wide
        $b7 = "bankislam.com.my" wide
        $b8 = "bankrakyat.com.my" wide
        $b9 = "alrajhibank.com.my" wide
        $b10 = "affinbank.com.my" wide

    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        pe.imports("mscoree.dll", "_CorExeMain") and
        (
            // same code base, possibly with renamed C2 / bank list
            4 of ($m*)
            or
            // renamed methods: WhatsApp ID harvest + browser DB queries + exfil JSON
            ( $wa1 and 1 of ($wa2, $wa3) and 2 of ($sq*) and 2 of ($js*) )
            or
            // bank-domain scanner: browser history/cookie SQL + bank list + geo/exfil
            ( 2 of ($sq*) and 4 of ($b*) and (2 of ($geo*) or 2 of ($js*) or $sql3 or $tmp) )
        )
}
import "pe"

rule MAL_Win64_Loader_DLL_side_loading_F1459E0F : malware loader
{
    meta:
        description         = "Detects Loader (DLL side-loading) sample 73ED0DDBF97B1F025AF3697F61F4A863 via patterns from sub_39CE01FE0, sub_39CE04C10, StartAddress, sub_39CE01530"
        author              = "Pushpendra Bharala"
        date                = "2026-12-18"
        hash                = "f1459e0fd9a5c3b3c26ae56e33bcba079a8ebce9d4162f8b4de2e815a9608eff"
        md5                 = "73ed0ddbf97b1f025af3697f61f4a863"
        classification      = "MALWARE"
        malware_type        = "Loader (DLL side-loading)"
        confidence          = "86%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:

        // XOR decryption loop (key 0xA): sub_39CE01FE0 @ 0x39CE02284 (39/39 bytes fixed, 1x in sample)
        $c1 = {
            49 83 C0 02     // add r8, 2
            49 83 C1 02     // add r9, 2
            49 83 C2 02     // add r10, 2
            41 0F B6 49 FF  // movzx ecx, byte ptr [r9-1]
            30 E1           // xor cl, ah
            41 32 41 FE     // xor al, [r9-2]
            C1 E1 08        // shl ecx, 8
            0F B6 C0        // movzx eax, al
            09 C8           // or eax, ecx
            66 41 89 42 FE  // mov [r10-2], ax
            4D 39 C3        // cmp r11, r8
        }

        // file: sub_39CE04C10 @ 0x39CE05297 (36/44 bytes fixed, 1x in sample)
        $c2 = {
            0F 29 84 24 ?? ?? ?? ??  // movaps [rsp+0BF8h+var_9C8], xmm0
            90                       // nop
            89 D0                    // mov eax, edx
            44 0F B6 01              // movzx r8d, byte ptr [rcx]
            83 C2 01                 // add edx, 1
            48 83 C1 01              // add rcx, 1
            83 E0 0F                 // and eax, 0Fh
            0F B6 9C 04 ?? ?? ?? ??  // movzx ebx, byte ptr [rsp+rax+0BF8h+StartupInfo.cb]
            44 01 C3                 // add ebx, r8d
            42 8D 04 0B              // lea eax, [rbx+r9]
            44 0F B6 C8              // movzx r9d, al
        }

        // discovery: StartAddress @ 0x39CE01446 (34/43 bytes fixed, 1x in sample)
        $c3 = {
            66 2E 0F 1F 84 00 ?? ?? ?? ??  // nop word ptr [rax+rax+00000000h]
            31 D2                          // xor edx, edx
            48 8D 0D ?? ?? ?? ??           // lea rcx, EnumFunc
            FF D7                          // call rdi
            B9 64 00 00 00                 // mov ecx, 64h
            FF D6                          // call rsi
            83 EB 01                       // sub ebx, 1
            75 ??                          // jnz short loc_39CE01450
            48 83 C4 20                    // add rsp, 20h
            31 C0                          // xor eax, eax
            5B                             // pop rbx
            5E                             // pop rsi
            5F                             // pop rdi
            C3                             // retn
        }

        // discovery: sub_39CE01530 @ 0x39CE019BD (39/44 bytes fixed, 1x in sample)
        $c4 = {
            89 F2                    // mov edx, esi
            41 31 F0                 // xor r8d, esi
            30 F0                    // xor al, dh
            45 0F B6 C0              // movzx r8d, r8b
            44 89 E2                 // mov edx, r12d
            41 89 C1                 // mov r9d, eax
            41 C1 E1 08              // shl r9d, 8
            45 09 C1                 // or r9d, r8d
            44 0F B7 05 ?? ?? ?? ??  // movzx r8d, cs:word_39CE180CA
            66 44 89 4C 24 ??        // mov [rsp+0AE8h+var_A98], r9w
            44 89 C0                 // mov eax, r8d
            45 31 C2                 // xor r10d, r8d
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 189KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        2 of ($c*)
}
import "pe"

rule MAL_Win32_Loader_DLL_side_loading_likely_Winos4_0__2659CC3D : malware loader
{
    meta:
        description         = "Detects c/c++ Loader (DLL side-loading) \x14 likely Winos4.0 / ValleyRAT (Silver Fox) sample 4009B275709ECC7ED2BD1CF2C4A15EBC via author strings and patterns from sub_10002DC0, sub_100043A0, sub_1001AD7F, sub_1001A8A8, sub_10020BB9"
        author              = "Pushpendra Bharala"
        date                = "2026-12-18"
        hash                = "2659cc3db2cfc17c13f517fd1ea537413f4183073c7921d661953178130f6b24"
        md5                 = "4009b275709ecc7ed2bd1cf2c4a15ebc"
        classification      = "MALWARE"
        malware_type        = "Loader (DLL side-loading) \x14 likely Winos4.0 / ValleyRAT (Silver Fox)"
        confidence          = "97%"
        family_hint         = "Winos4.0 / ValleyRAT (Silver Fox) (facai2024, carqsessiont, cmanager)"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = ":Sun:Sunday:Mon:Monday:Tue:Tuesday:Wed:Wednesday:Thu:Thursday:Fri:Friday:Sat:Saturday" ascii wide // distinctive author string - sub_100BD0C0
        $s2 = "regex_error(error_backref): The expression contained an invalid back reference." ascii // distinctive author string - sub_1006D3F0
        $s3 = "regex_error(error_badbrace): The expression contained an invalid range in a {} expression." ascii // distinctive author string - sub_1006D3F0
        $s4 = "regex_error(error_badrepeat): One of *?+{ was not preceded by a valid regular expression." ascii // distinctive author string - sub_1006D3F0
        $s5 = "regex_error(error_brace): The expression contained mismatched { and }." ascii // distinctive author string - sub_1006D3F0
        $s6 = "regex_error(error_brack): The expression contained mismatched [ and ]." ascii // distinctive author string - sub_1006D3F0
        $s7 = "regex_error(error_collate): The expression contained an invalid collating element name." ascii // distinctive author string - sub_1006D3F0
        $s8 = "regex_error(error_ctype): The expression contained an invalid character class name." ascii // distinctive author string - sub_1006D3F0
        $s9 = "regex_error(error_escape): The expression contained an invalid escaped character, or a trailing escape." ascii // distinctive author string - sub_1006D3F0
        $s10 = "regex_error(error_paren): The expression contained mismatched ( and )." ascii // distinctive author string - sub_1006D3F0

        // FNV-1 offset basis: sub_10002DC0 @ 0x10002DDB (42/43 bytes fixed, 1x in sample)
        $c1 = {
            53                 // push ebx
            8B 5D ??           // mov ebx, [ebp+arg_4]
            57                 // push edi
            8B F9              // mov edi, ecx
            0F B6 03           // movzx eax, byte ptr [ebx]
            0F B6 53 01        // movzx edx, byte ptr [ebx+1]
            35 C5 9D 1C 81     // xor eax, 811C9DC5h
            0F B6 4B 03        // movzx ecx, byte ptr [ebx+3]
            69 C0 93 01 00 01  // imul eax, 1000193h
            33 D0              // xor edx, eax
            69 C2 93 01 00 01  // imul eax, edx, 1000193h
            0F B6 53 02        // movzx edx, byte ptr [ebx+2]
            33 D0              // xor edx, eax
        }

        // FNV-1 offset basis: sub_100043A0 @ 0x100044AE (35/41 bytes fixed, 1x in sample)
        $c2 = {
            89 45 ??           // mov [ebp+var_18], eax
            E8 ?? ?? ?? ??     // call sub_10006960
            8B 55 ??           // mov edx, [ebp+arg_0]
            0F B6 C2           // movzx eax, dl
            35 C5 9D 1C 81     // xor eax, 811C9DC5h
            69 C8 93 01 00 01  // imul ecx, eax, 1000193h
            8B C2              // mov eax, edx
            C1 E8 08           // shr eax, 8
            0F B6 C0           // movzx eax, al
            33 C1              // xor eax, ecx
            69 C8 93 01 00 01  // imul ecx, eax, 1000193h
        }

        // code injection / in-memory loading: sub_1001AD7F @ 0x1001AD86 (27/40 bytes fixed, 1x in sample)
        $c3 = {
            56                 // push esi
            8B F1              // mov esi, ecx
            57                 // push edi
            33 FF              // xor edi, edi
            39 7E 2C           // cmp [esi+2Ch], edi
            0F 85 ?? ?? ?? ??  // jnz loc_1001AE8D
            6A 1C              // push 1Ch
            8D 45 ??           // lea eax, [ebp+var_1C]
            57                 // push edi
            50                 // push eax
            E8 ?? ?? ?? ??     // call sub_100D7D70
            83 C4 0C           // add esp, 0Ch
            E8 ?? ?? ?? ??     // call sub_10019695
            57                 // push edi
            57                 // push edi
            6A 01              // push 1
            57                 // push edi
        }

        // code injection / in-memory loading: sub_1001A8A8 @ 0x1001A8DD (33/44 bytes fixed, 1x in sample)
        $c4 = {
            8B CF                 // mov ecx, edi
            FF 75 ??              // push [ebp+arg_C]
            83 C8 04              // or eax, 4
            C7 45 ?? FF FF FF FF  // mov [ebp+var_4], 0FFFFFFFFh
            50                    // push eax
            E8 ?? ?? ?? ??        // call sub_1001AD7F
            85 C0                 // test eax, eax
            75 ??                 // jnz short loc_1001A90B
            8B 07                 // mov eax, [edi]
            8B 70 78              // mov esi, [eax+78h]
            8B CE                 // mov ecx, esi
            FF 15 ?? ?? ?? ??     // call ds:___guard_check_icall_fptr
            8B CF                 // mov ecx, edi
            FF D6                 // call esi
            33 C0                 // xor eax, eax
        }

        // code injection / in-memory loading: sub_10020BB9 @ 0x10020BDB (30/44 bytes fixed, 1x in sample)
        $c5 = {
            83 7E 28 00        // cmp dword ptr [esi+28h], 0
            75 ??              // jnz short loc_10020BFE
            FF 15 ?? ?? ?? ??  // call ds:__imp_GetCurrentThreadId
            50                 // push eax
            6A 00              // push 0
            68 ?? ?? ?? ??     // push offset sub_10026263
            6A 05              // push 5
            FF 15 ?? ?? ?? ??  // call ds:__imp_SetWindowsHookExW
            89 46 28           // mov [esi+28h], eax
            85 C0              // test eax, eax
            74 ??              // jz short loc_10020C0C
            89 7E 14           // mov [esi+14h], edi
            5F                 // pop edi
            5E                 // pop esi
            5D                 // pop ebp
            C2 04 00           // retn 4
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 6MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
import "pe"

rule MAL_Win32_Ransomware_BE9CB697 : malware ransomware
{
    meta:
        description         = "Detects c/c++ Ransomware sample 6944333A86E5C753E016E5525047A4E1 via author strings"
        author              = "Pushpendra Bharala"
        date                = "2026-12-18"
        hash                = "be9cb69705da02ced6f7f8374654b6cdb92e416a09b41caa5842f90d8c1bd654"
        md5                 = "6944333a86e5c753e016e5525047a4e1"
        classification      = "MALWARE"
        malware_type        = "Ransomware"
        confidence          = "97%"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "Unable to dump stack trace: Unable to open debug info: s" ascii // distinctive author string - sub_10026B10
        $s2 = "additional stack frames skipped...)\ninvalid enum value" ascii // distinctive author string - sub_10029300
        $s3 = "source and destination arguments have non-equal lengths" ascii // distinctive author string - sub_100025D0
        $s4 = "error.Unexpected NTSTATUS=0xx" ascii // distinctive author string - sub_10060210
        $s5 = "error.Unexpected: GetLastError(d" ascii // distinctive author string - sub_100442C0
        $s6 = "for loop over objects with non-equal lengths" ascii // distinctive author string - sub_100566D0
        $s7 = "shift amount is greater than the type size" ascii // distinctive author string - sub_10007080
        $s8 = "'noreturn' function returned" ascii // distinctive author string - sub_10028F60
        $s9 = "integer does not fit in destination type" ascii // distinctive author string - sub_10002630
        $s10 = "sentinel mismatch: expected anyany" ascii // distinctive author string - sub_10044C70

    condition:
        uint16(0) == 0x5A4D and
        filesize < 21MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        7 of ($s*)
}
import "pe"

rule MAL_Win64_Loader_DLL_side_loading_0924C28C : malware loader
{
    meta:
        description         = "Detects c/c++ Loader (DLL side-loading) sample B0BF1340F366A770FB9EBAB501E2282A.fil via author strings and patterns from sub_180127D70, sub_1801277C0, sub_18012E45C, sub_18013F428, sub_18013414C"
        author              = "Pushpendra Bharala"
        date                = "2026-12-18"
        hash                = "0924c28cb6be6545f881f5c04c41d198375c243ecb7bc22b0873c59ab61aea5b"
        md5                 = "b0bf1340f366a770fb9ebab501e2282a"
        classification      = "MALWARE"
        malware_type        = "Loader (DLL side-loading)"
        confidence          = "97%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = ".method static void Main() cil managed\x0D\n{\x0D\n  .entrypoint\x0D\n  .maxstack 0\x0D\n  loop:\x0D\n  br.s loop\x0D\n}" ascii // distinctive author string - sub_1801190A0
        $s2 = "(api decrypt FAIL)" ascii // suspicious keyword - sub_18010A680
        $s3 = "(dll decrypt FAIL)" ascii // suspicious keyword - sub_18010A680
        $s4 = "using System.Threading;\x0D\nclass LabTripHangCs {\x0D\n  static void Main() { Thread.Sleep(Timeout.Infinite); }\x0D\n}" ascii // distinctive author string - sub_180118F50
        $s5 = ".assembly extern mscorlib {}\x0D\n.assembly lab_trip_hang {}" ascii // distinctive author string - sub_1801190A0
        $s6 = "\\SysWOW64\\scrobj.dll" ascii // executable or script name - sub_1801198E0
        $s7 = ".namespace L%05d { .class C%05d { } }" ascii // distinctive author string - sub_1801190A0
        $s8 = "failure %s reset= 86400 actions= //" ascii // distinctive author string - sub_1800FF0C0
        $s9 = "SumatraPDF.exe" ascii // executable or script name - sub_1800013E0
        $s10 = "mod=0x%08lX fn=0x%08lX" ascii // distinctive author string - sub_18010A680

        // XOR decryption loop: sub_180127D70 @ 0x180127F37 (40/41 bytes fixed, 1x in sample)
        $c1 = {
            6B C8 2F           // imul ecx, eax, 2Fh
            80 C1 3D           // add cl, 3Dh
            0F B6 C1           // movzx eax, cl
            03 D0              // add edx, eax
            41 33 D1           // xor edx, r9d
            C1 CA 13           // ror edx, 13h
            69 C2 6B CA EB 85  // imul eax, edx, 85EBCA6Bh
            44 8B C8           // mov r9d, eax
            41 C1 E9 10        // shr r9d, 10h
            44 33 C8           // xor r9d, eax
            45 84 C0           // test r8b, r8b
            75 ??              // jnz short loc_180127F10
            41 8B C9           // mov ecx, r9d
        }

        // XOR decryption loop: sub_1801277C0 @ 0x180127814 (39/40 bytes fixed, 1x in sample)
        $c2 = {
            44 0F B6 0B        // movzx r9d, byte ptr [rbx]
            80 C1 3D           // add cl, 3Dh
            0F B6 D1           // movzx edx, cl
            03 D0              // add edx, eax
            33 D7              // xor edx, edi
            C1 CA 13           // ror edx, 13h
            69 C2 6B CA EB 85  // imul eax, edx, 85EBCA6Bh
            8B F8              // mov edi, eax
            C1 EF 10           // shr edi, 10h
            33 F8              // xor edi, eax
            45 84 C9           // test r9b, r9b
            75 ??              // jnz short loc_180127802
            45 33 C0           // xor r8d, r8d
            8B D7              // mov edx, edi
        }

        // dynamic resolution: sub_18012E45C @ 0x18012E489 (19/31 bytes fixed, 1x in sample)
        $c3 = {
            48 8B CB              // mov rcx, rbx
            48 89 05 ?? ?? ?? ??  // mov cs:qword_180273120, rax
            FF 15 ?? ?? ?? ??     // call cs:GetProcAddress
            48 89 05 ?? ?? ?? ??  // mov cs:qword_180273128, rax
            33 C0                 // xor eax, eax
            48 83 C4 20           // add rsp, 20h
            5B                    // pop rbx
            C3                    // retn
        }

        // dynamic resolution: sub_18013F428 @ 0x18013F58F (40/43 bytes fixed, 1x in sample)
        $c4 = {
            48 8B 5C 24 ??           // mov rbx, [rsp+48h+arg_0]
            48 8B 74 24 ??           // mov rsi, [rsp+48h+arg_18]
            48 83 C4 20              // add rsp, 20h
            41 5F                    // pop r15
            41 5E                    // pop r14
            41 5D                    // pop r13
            41 5C                    // pop r12
            5F                       // pop rdi
            C3                       // retn
            48 8B C3                 // mov rax, rbx
            49 87 84 FD 20 3E 27 00  // xchg rax, rva qword_180273E20[r13+rdi*8]
            48 85 C0                 // test rax, rax
            74 ??                    // jz short loc_18013F5C0
            48 8B CB                 // mov rcx, rbx
        }

        // dynamic resolution: sub_18013414C @ 0x18013415E (40/44 bytes fixed, 1x in sample)
        $c5 = {
            41 55                    // push r13
            41 56                    // push r14
            41 57                    // push r15
            48 83 EC 20              // sub rsp, 20h
            8B F9                    // mov edi, ecx
            4C 8D 3D ?? ?? ?? ??     // lea r15, cs:180000000h
            49 83 CE FF              // or r14, 0FFFFFFFFFFFFFFFFh
            4D 8B E1                 // mov r12, r9
            49 8B E8                 // mov rbp, r8
            4C 8B EA                 // mov r13, rdx
            49 8B 84 FF 08 38 27 00  // mov rax, rva qword_180273808[r15+rdi*8]
            90                       // nop
            49 3B C6                 // cmp rax, r14
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 12MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
import "pe"

rule MAL_Win64_Loader_Dropper_9D4A1DB2 : malware loader_dropper
{
    meta:
        description         = "Detects c/c++ Loader / Dropper sample 57469D15B55750D2D381820F3664CFC1.fil via author strings and patterns from inject_apc, av_kill_round, setup_kernel_driver.isra.0"
        author              = "Pushpendra Bharala"
        date                = "2026-12-22"
        hash                = "9d4a1db2ec245d2016517e0b94f970c62c68488ed5e9e3c95fb36255890dda29"
        md5                 = "57469d15b55750d2d381820f3664cfc1"
        classification      = "MALWARE"
        malware_type        = "Loader / Dropper"
        confidence          = "77%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection" ascii // distinctive author string - protection_thread
        $s2 = "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet" ascii // distinctive author string - protection_thread
        $s3 = "cmd.exe /c %s" ascii // command execution - run_cmd_hidden.constprop.0
        $s4 = "SOFTWARE\\Microsoft\\Windows Defender\\Features" ascii // distinctive author string - protection_thread
        $s5 = "SYSTEM\\CurrentControlSet\\Control\\CI\\Config" ascii // distinctive author string - protection_thread
        $s6 = "VirtualQuery failed for %d bytes at address %p" ascii // distinctive author string - mark_section_writable
        $s7 = "VirtualProtect failed with code 0x%x" ascii // distinctive author string - mark_section_writable
        $s8 = "\\\\.\\mhyprot2" ascii // named pipe or device - setup_kernel_driver.isra.0
        $s9 = "Address %p has no image-section" ascii // distinctive author string - mark_section_writable
        $s10 = "%s\\mhyprot.sys" ascii // executable or script name - setup_kernel_driver.isra.0

        // code injection / in-memory loading: inject_apc @ 0x2CB5B1574 (20/22 bytes fixed, 1x in sample)
        $c1 = {
            FF D7        // call rdi
            85 C0        // test eax, eax
            75 ??        // jnz short loc_2CB5B15B3
            31 C0        // xor eax, eax
            31 D2        // xor edx, edx
            45 31 C9     // xor r9d, r9d
            45 31 C0     // xor r8d, r8d
            89 54 24 ??  // mov dword ptr [rsp+228h+bInheritHandles], edx
            31 C9        // xor ecx, ecx
        }

        // code injection / in-memory loading: av_kill_round @ 0x2CB5B1921 (43/44 bytes fixed, 1x in sample)
        $c2 = {
            66 0F FC C5     // paddb xmm0, xmm5
            66 0F FC F3     // paddb xmm6, xmm3
            66 0F D8 C4     // psubusb xmm0, xmm4
            66 0F 74 C2     // pcmpeqb xmm0, xmm2
            66 0F 74 C2     // pcmpeqb xmm0, xmm2
            66 0F DB C8     // pand xmm1, xmm0
            66 0F DF C6     // pandn xmm0, xmm6
            66 0F EB C1     // por xmm0, xmm1
            0F 29 44 04 ??  // movaps xmmword ptr [rsp+rax+1C8h+Str], xmm0
            48 83 C0 10     // add rax, 10h
            48 39 D0        // cmp rax, rdx
        }

        // persistence / self-install: setup_kernel_driver.isra.0 @ 0x2CB5B1EA2 (37/43 bytes fixed, 1x in sample)
        $c3 = {
            74 ??                             // jz short loc_2CB5B1F03
            41 89 C4                          // mov r12d, eax
            48 8D 73 30                       // lea rsi, [rbx+30h]
            4D 69 E4 28 01 00 00              // imul r12, 128h
            49 01 F4                          // add r12, rsi
            66 66 2E 0F 1F 84 00 ?? ?? ?? ??  // nop word ptr [rax+rax+00000000h]
            48 8B 6E E8                       // mov rbp, [rsi-18h]
            48 85 ED                          // test rbp, rbp
            79 ??                             // jns short loc_2CB5B1EF7
            0F B7 7E FE                       // movzx edi, word ptr [rsi-2]
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 3MB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}

import "pe"

rule Loader_Cliphist_FourthCoffee
{
    meta:
        description = "x64 crypter/loader posing as cliphist.exe (Fourth Coffee): self-decrypting section, AES/ChaCha/XOR stage-2 drop, UAC bypass, Defender exclusions"
        author      = "Pushpendra Bharala"
        date        = "2026-12-24"
        hash1       = "83dc6a0d229fd0f67c6cc6a1ab48d6a527d28d24f0c84457831cb6919dca0b5c"
        hash2       = "9a47200ee60d230e8ebf5e4ede44784072cd17ddc8a62b7870cb350043e2ae96"
        confidence  = "high"

    strings:
        // build-specific crypto material
        $k_xor     = { 33 F3 49 6E 39 BE 57 B4 28 01 76 66 15 9F AA 22 }   // section XOR key
        $k_aes     = { A5 BB F2 DA DD 74 08 49 04 FC C8 0D 6D FC 17 5D }   // AES-128-CTR key
        $k_nonce   = { 44 58 E7 A6 AE 85 18 B1 8E A5 CE 93 }               // AES nonce
        $k_marker  = { BA 13 6E B6 A6 D4 D2 D1 42 BA E4 73 34 16 69 DE }   // enc "VHUZVNHG"
        // code
        $c_entry   = { 56 48 81 EC A0 03 00 00 48 8D 44 24 24 35 07 55 AE 3E 89 44 24 24 }
        $c_mba     = { 44 89 CA 83 F2 FF 45 89 C3 41 83 F3 FF 44 89 D6 83 F6 FF 44 21 D2 41 21 F1 44 09 CA 45 21 D3 41 21 F0 45 09 C3 44 31 DA }
        // ChaCha20 constant hidden with a single-byte XOR (0xB4 in this build; any key for rebuilds)
        $chacha_x  = "expand 32-byte k" xor(0x01-0xff)
        // artefacts
        $sec       = "ujdethkj" ascii
        $filler    = "wfwaqs lvhmemga kqynfyg uwhphliv fgieau" ascii
        $v1        = "Fourth Coffee" wide
        $v2        = "cliphist.exe" wide
        $v3        = "Preview Handler Host" wide

    condition:
        uint16(0) == 0x5A4D and pe.is_64bit() and
        (
            // this build, any overlay
            3 of ($k_*, $c_*)
            or ( 1 of ($k_*, $c_*) and ($sec or 2 of ($v*)) and #filler > 1000 )
            // rebuilds: same structure, new keys / section names
            or (
                filesize > 5MB and
                pe.number_of_imports <= 10 and
                pe.imports("KERNEL32.dll", "VirtualProtect") and
                pe.imports("KERNEL32.dll", "VirtualAlloc") and
                pe.imports("KERNEL32.dll", "LoadLibraryW") and
                not pe.imports("KERNEL32.dll", "GetProcAddress") and
                for 3 i in (0 .. pe.number_of_sections - 1) : ( pe.sections[i].name matches /^[a-z]{8}$/ ) and
                for any i in (0 .. pe.number_of_sections - 1) : ( pe.sections[i].raw_data_size > 5000000 ) and
                ( $chacha_x or $c_mba or $v1 )
            )
        )
}

rule Bot_Cliphist_Stage2_FakeTaskhostw
{
    meta:
        description = "Stage 2 C2 bot decrypted by the cliphist loader (fake taskhostw.exe): ror(i%7+1)^(13i+0xB3) string decoder, encoded C2 domains/mutex, chunked tasking, CMSTPLUA UAC bypass, NtRaiseHardError BSOD"
        author      = "Pushpendra Bharala"
        date        = "2026-12-24"
        hash1       = "87548172dd685a261bed2a15b8c2d924c2459359e33a3c7c6bfd11c9b443ea13"
        confidence  = "high"

    strings:
        // code: string decoder (ror by i%7+1, XOR (13*i+0xB3)), forced BSOD
        $c_dec  = { B9 07 00 00 00 31 D2 48 F7 F1 48 89 D1 48 83 C1 01 41 D3 E8 [6-12] B9 07 00 00 00 31 D2 48 F7 F1 48 83 C2 01 B9 08 00 00 00 48 29 D1 41 D3 E1 45 09 C8 }
        $c_key  = { 0F B6 C0 6B C0 0D 05 B3 00 00 00 25 FF 00 00 00 }
        $c_bsod = { B9 20 04 00 C0 31 D2 45 31 C0 45 31 C9 C7 44 24 20 06 00 00 00 }
        // encoded config
        $e_c2_1 = { BD 00 BE 00 15 00 5B 00 11 00 E6 00 37 00 C2 00 D1 00 3A 00 A5 00 A5 00 08 00 16 00 34 00 61 00 07 00 6E 00 }  // moooooooooooops.cv
        $e_c2_2 = { B5 00 BA 00 CD 00 FB 00 71 00 67 00 B5 00 40 00 E1 00 F2 00 }  // intelij.cv
        $e_c2_3 = { BD 00 CE 00 25 00 9B 00 50 00 A6 00 BA 00 D6 00 A5 00 DA 00 05 00 06 00 4E 00 9A 00 14 00 4C 00 6D 00 3F 00 5E 00 F1 00 }  // msicenterservice.com
        $e_c2_4 = { BD 00 BE 00 ED 00 9A 00 39 00 20 00 37 00 }  // mops.to
        $e_mtx  = { E9 B2 15 8B D0 26 AE B8 B9 32 14 65 88 9C 56 10 67 BF 1F 36 7B 41 8A }  // Global\RuntimeBrokerAds
        // plaintext
        $s1 = "%s_%s_tempchunk_%d" ascii
        $s2 = "%s_%s_chunk_%d" ascii
        $s3 = "%s_%s_chunk_" ascii
        $u1 = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" wide
        $u2 = "Elevation:Administrator!new:" wide
        $v1 = "Microsoft Runtime Service" wide
        $v2 = "taskhostw.exe" wide
        $v3 = "2.8.19516.746" wide

    condition:
        uint16(0) == 0x5A4D and pe.is_64bit() and filesize < 3MB and
        (
            ( $c_dec and $c_key and ($c_bsod or 1 of ($e_*)) )
            or 2 of ($e_*)
            or ( 1 of ($c_*) and 1 of ($s*) and 1 of ($u*) )
            or (
                for any i in (0 .. pe.number_of_sections - 1) : ( pe.sections[i].name == ".strenc" ) and
                ( (2 of ($s*) and 1 of ($u*)) or (1 of ($s*) and 2 of ($v*)) )
            )
        )
}
import "pe"

rule MAL_Win64_Evasive_loader_backdoor_API_hashing_anti_B71FE641 : malware evasive_loader_backdoor
{
    meta:
        description         = "Detects c/c++ Evasive loader / backdoor (API hashing, anti-analysis) sample 180CEA6E590425669DED55F9D76E86D3.fil via author strings and patterns from sub_180012780, sub_18000304C, sub_180012E80, sub_180013634, sub_1800013A8"
        author              = "Pushpendra Bharala"
        date                = "2026-12-24"
        hash                = "b71fe641fe86501b1ed6f9e47950aa9e38c3c1716a593102b5bd6c8aec20a35b"
        md5                 = "180cea6e590425669ded55f9d76e86d3"
        classification      = "MALWARE"
        malware_type        = "Evasive loader / backdoor (API hashing, anti-analysis)"
        confidence          = "84%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "PROBE: worker exceeded 45s fence - route marked dead (PAC/proxy stalled)" ascii // distinctive author string - sub_18000CDD4
        $s2 = "\\StringFileInfo\\%04X%04X\\CompanyName" ascii // distinctive author string - sub_18000E9AC
        $s3 = "https://" ascii wide // URL - sub_1800124F4
        $s4 = "CoInitializeEx/CoCreateInstance" ascii // distinctive author string - sub_180005390
        $s5 = "%s\\avp%04X.tmp" ascii // executable or script name - sub_180003F4C
        $s6 = "\\VarFileInfo\\Translation" ascii // distinctive author string - sub_18000E9AC
        $s7 = "%s\\Microsoft\\%08lX" ascii // distinctive author string - sub_180013E64
        $s8 = "%s.tmp" ascii // executable or script name - sub_180006160
        $s9 = "C:\\ProgramData" ascii // distinctive author string - sub_1800147B4
        $s10 = "skip guard-off" ascii // distinctive author string - sub_1800048D8

        // TEA delta (negated): sub_180012780 @ 0x1800129B9 (28/40 bytes fixed, 1x in sample)
        $c1 = {
            48 8B D8              // mov rbx, rax
            E8 ?? ?? ?? ??        // call sub_180015FE8
            48 8B C8              // mov rcx, rax
            48 8B D3              // mov rdx, rbx
            E8 ?? ?? ?? ??        // call sub_18000FC24
            FF C6                 // inc esi
            41 81 EE 47 86 C8 61  // sub r14d, 61C88647h
            41 8A C7              // mov al, r15b
            88 05 ?? ?? ?? ??     // mov cs:byte_1800442AC, al
            83 FE 10              // cmp esi, 10h
        }

        // XOR decryption loop: sub_18000304C @ 0x18000329B (24/24 bytes fixed, 1x in sample)
        $c2 = {
            41 03 C0     // add eax, r8d
            0F B6 C0     // movzx eax, al
            47 88 04 3B  // mov [r11+r15], r8b
            42 8A 04 38  // mov al, [rax+r15]
            41 30 04 24  // xor [r12], al
            4C 03 E3     // add r12, rbx
            4C 2B F3     // sub r14, rbx
        }

        // dynamic resolution: sub_180012E80 @ 0x180012EBA (35/43 bytes fixed, 1x in sample)
        $c3 = {
            0F BE C2              // movsx eax, dl
            6B C8 4A              // imul ecx, eax, 4Ah
            80 E9 19              // sub cl, 19h
            32 8C 16 ?? ?? ?? ??  // xor cl, ds:rva byte_18001D399[rsi+rdx]
            88 4C 14 ??           // mov [rsp+rdx+180h+LibFileName], cl
            48 03 D3              // add rdx, rbx
            48 8D 42 01           // lea rax, [rdx+1]
            48 83 F8 0C           // cmp rax, 0Ch
            72 ??                 // jb short loc_180012EBA
            48 8D 4C 24 ??        // lea rcx, [rsp+180h+LibFileName]
            C6 44 24 ?? 00        // mov [rsp+180h+var_155], 0
        }

        // dynamic resolution: sub_180013634 @ 0x18001364F (32/37 bytes fixed, 1x in sample)
        $c4 = {
            33 D2                 // xor edx, edx
            0F BE C2              // movsx eax, dl
            4C 8D 05 ?? ?? ?? ??  // lea r8, unk_18001D371
            6B C8 4A              // imul ecx, eax, 4Ah
            80 C1 1F              // add cl, 1Fh
            42 32 0C 02           // xor cl, [rdx+r8]
            88 4C 14 ??           // mov [rsp+rdx+68h+LibFileName], cl
            49 03 D1              // add rdx, r9
            48 8D 42 01           // lea rax, [rdx+1]
            48 83 F8 0D           // cmp rax, 0Dh
        }

        // dynamic resolution: sub_1800013A8 @ 0x18000148D (32/38 bytes fixed, 1x in sample)
        $c5 = {
            8D 5E F0              // lea ebx, [rsi-10h]
            48 63 07              // movsxd rax, dword ptr [rdi]
            49 39 2C C6           // cmp [r14+rax*8], rbp
            75 ??                 // jnz short loc_1800014CD
            83 7F FC 02           // cmp dword ptr [rdi-4], 2
            74 ??                 // jz short loc_1800014AD
            39 6F FC              // cmp [rdi-4], ebp
            4C 8B 05 ?? ?? ?? ??  // mov r8, cs:qword_180020428
            4C 0F 45 C1           // cmovnz r8, rcx
            8B 57 F8              // mov edx, [rdi-8]
            49 8B C8              // mov rcx, r8
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 247KB and
        pe.is_pe and pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 7 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
rule Backdoor_Win64_HAVOC_dll
{
    meta:
        author = "Pushpendra Bharala"
        description = "PDF resource extraction + AES decryption + process hunting"
		MD5 = "491b826822ca82fc720d40b14ce0eb42"
        confidence = "high"

    strings:

        // --- Resource extraction ---
		//lea     r8, Type        ; "PDF"
		//mov     edx, 65h ; 'e'  ; lpName
		//mov     rcx, cs:qword_18007FB60 ; hModule
		//call    cs:FindResourceW
		//mov     r15, rax
		//mov     rdx, rax        ; hResInfo
		//mov     rcx, cs:qword_18007FB60 ; hModule
		//call    cs:LoadResource
		//mov     rsi, rax
        $res_bytes = { 
            4C 8D 05 AE 2D 04 00 BA 65 00 00 00 48 8B 0D 5A 6F 07 00 FF 15 ?? ?? 04 00 4C 8B F8 48 8B D0 48 8B 0D 47 6F 07 00 FF 15 ?? ?? 04 00 48 8B F0
        }

        // --- File drop sequence ---
		//lea     rcx, [rsp+1A8h+var_138]
		//call    sub_180048970
		//mov     [rsp+1A8h+var_188], 1
		//mov     r9d, 40h ; '@'
		//mov     r8d, 20h ; ' '
		//lea     rdx, aEvidencePdf ; "./evidence.pdf"
		//lea     rcx, [rsp+1A8h+var_138]
		//call    sub_1800045F0

       $drop_bytes = { 
            C7 44 24 20 01 00 00 00 41 B9 40 00 00 00 41 B8 20 00 00 00 48 8D 15 89 2A 04 00 48 8D 4C 24 70 E8 BF B6 FF FF
        }

        // --- AES key derivation ---
		//mov     r8, [rsp+0A8h+phHash] ; hBaseData
		//lea     rax, [rsp+0A8h+phKey]
		//mov     rcx, [rsp+0A8h+phProv] ; hProv
		//xor     r9d, r9d        ; dwFlags
		//mov     edx, 6610h      ; Algid
		//mov     qword ptr [rsp+0A8h+dwFlags], rax ; phKey
		//call    cs:CryptDeriveKey

        $derive_bytes = { 
            4C 8B 44 24 48 48 8D 44 24 50 48 8B 4C 24 40 45 33 C9 BA 10 66 00 00 48 89 44 24 20 FF 15 ?? ?? 04 00
        }

        // --- Decryption call ---
		//mov     rcx, [rsp+0A8h+phKey] ; hKey
		//lea     rax, [rsp+0A8h+var_70]
		//mov     [rsp+0A8h+pdwDataLen], rax ; pdwDataLen
		//xor     r9d, r9d        ; dwFlags
		//xor     r8d, r8d        ; Final
		//mov     qword ptr [rsp+0A8h+dwFlags], r13 ; pbData
		//xor     edx, edx        ; hHash
		//call    cs:CryptDecrypt
		//mov     rcx, rbp

        $decrypt_bytes = { 
            48 8B 4C 24 50 48 8D 44 24 38 48 89 44 24 28 45 33 C9 45 33 C0 4C 89 6C 24 20 33 D2 FF 15 ?? ?? 04 00 48 8B CD
        }

        // --- Strings ---
        $dll = "simpleinjsys3.dll" ascii wide
        $forwardedExport = "WorkFoldersShell.dllCanUnloadNow" ascii wide

        // --- Process hunting ---
        $snap = "CreateToolhelp32Snapshot"
        $first = "Process32FirstW"
        $next = "Process32NextW"

    condition:
        uint16(0) == 0x5A4D and
        $res_bytes and $drop_bytes and $derive_bytes and $decrypt_bytes and
        $dll and $forwardedExport and $snap and $first and $next
}

rule RunPE_Schtasks_Persistence_Loader
{
    meta:
        author = "Pushpendra Bharala"
        description = "Detects RunPE style loader resolving injection APIs dynamically and building schtasks persistence command"
        date = "2026-05-07"
        version = "1.0"
        category = "malware.loader"

    strings:

        //loc_62C42E0B:
        //mov     [esp+778h+lpProcName], offset aVirtualallocex ; "VirtualAllocEx"
        //mov     eax, [ebp+hModule]
        //mov     [esp+778h+lpLibFileName], eax ; hModule
        //mov     eax, ds:__imp_GetProcAddress
        //call    eax ; __imp_GetProcAddress
        //sub     esp, 8
        //mov     [ebp+var_34], eax
        //mov     [esp+778h+lpProcName], offset aWriteprocessme ; "WriteProcessMemory"
        //mov     eax, [ebp+hModule]
        //mov     [esp+778h+lpLibFileName], eax ; hModule
        //mov     eax, ds:__imp_GetProcAddress
        //call    eax ; __imp_GetProcAddress
        //sub     esp, 8
        //mov     [ebp+var_38], eax
        //mov     [esp+778h+lpProcName], offset aReadprocessmem ; "ReadProcessMemory"
        //mov     eax, [ebp+hModule]
        //mov     [esp+778h+lpLibFileName], eax ; hModule

        $runpe_api_resolve_1 = {C7 44 24 04 ?? ?? ?? ?? 8B 45 D0 89 04 24 A1 ?? ?? ?? ?? FF D0 83 EC 08 89 45 CC C7 44 24 04 ?? ?? ?? ?? 8B 45 D0 89 04 24 A1 ?? ?? ?? ?? FF D0 83 EC 08 89 45 C8 C7 44 24 04 ?? ?? ?? ?? 8B 45 D0 89 04 24}

        //mov     [ebp+var_44], eax
        //mov     [esp+778h+lpProcName], offset aResumethread ; "ResumeThread"
        //mov     eax, [ebp+hModule]
        //mov     [esp+778h+lpLibFileName], eax ; hModule
        //mov     eax, ds:__imp_GetProcAddress
        //call    eax ; __imp_GetProcAddress
        //sub     esp, 8
        //mov     [ebp+var_48], eax
        //mov     [esp+778h+lpProcName], offset aCreateprocessa ; "CreateProcessA"
        //mov     eax, [ebp+hModule]
        //mov     [esp+778h+lpLibFileName], eax ; hModule
        //mov     eax, ds:__imp_GetProcAddress
        //call    eax ; __imp_GetProcAddress
        //sub     esp, 8
        //mov     [ebp+var_4C], eax
        //mov     [esp+778h+lpProcName], offset aTerminateproce ; "TerminateProcess"
        //mov     eax, [ebp+hModule]

        $runpe_api_resolve_2 = {89 45 BC C7 44 24 04 ?? ?? ?? ?? 8B 45 D0 89 04 24 A1 ?? ?? ?? ?? FF D0 83 EC 08 89 45 B8 C7 44 24 04 ?? ?? ?? ?? 8B 45 D0 89 04 24 A1 ?? ?? ?? ?? FF D0 83 EC 08 89 45 B4 C7 44 24 04 ?? ?? ?? ?? 8B 45 D0 89}

        //loc_62C433FD:
        //mov     eax, [ebp+var_2C]
        //lea     edx, [eax+eax]
        //mov     eax, [ebp+var_7C]
        //add     eax, edx
        //movzx   eax, word ptr [eax]
        //shr     ax, 0Ch
        //cmp     ax, 3
        //jnz     loc_62C434BE

        $reloc_check = { 8B 45 D4 8D 14 00 8B 45 84 01 D0 0F B7 00 66 C1 E8 0C 66 83 F8 03 0F 85 }

        //lea     eax, [ebp+Buffer]
        //mov     [esp+0CA8h+nSize], eax
        //mov     [esp+0CA8h+lpFilename], offset aSSchtasksExe ; "%s\\schtasks.exe"
        //lea     eax, [ebp+ApplicationName]
        //mov     [esp+0CA8h+hModule], eax
        //call    sub_62C5F140
        //lea     edx, [ebp+CommandLine]
        //mov     eax, 0
        //mov     ecx, 0C3h
        //mov     edi, edx
        //rep stosd
        //lea     eax, [ebp+FileName]
        //mov     [esp+0CA8h+bInheritHandles], eax
        //lea     eax, [ebp+var_6EA]
        //mov     [esp+0CA8h+lpThreadAttributes], eax
        //lea     eax, [ebp+ApplicationName]
        //mov     [esp+0CA8h+nSize], eax
        //mov     [esp+0CA8h+lpFilename], offset aSCreateTnSTrSS ; "\"%s\" /Create /TN %s /TR \"\\\"%s\\\""... 
        //lea     eax, [ebp+CommandLine]

        $schtask_builder = { 8D 85 D0 F3 FF FF 89 44 24 08 C7 44 24 04 ?? ?? ?? ?? 8D 85 D4 F4 FF FF 89 04 24 E8 ?? ?? ?? ?? 8D 95 D8 F5 FF FF B8 00 00 00 00 B9 C3 00 00 00 89 D7 F3 AB 8D 85 94 FB FF FF 89 44 24 10 8D 85 16 F9 FF FF 89 44 24 0C 8D 85 D4 F4 FF FF 89 44 24 08 C7 44 24 04 ?? ?? ?? ?? 8D 85 D8 F5 FF FF }

       
     condition:
        uint16(0) == 0x5A4D and
        all of them
}

rule XWorm_Downloader_dll
{
    
    meta:
        author = "Pushpendra Bharala"
        description = "Detects WinINet-based downloader with catbox usage and in-memory allocation pattern"
		MD5 = "30AD3C31AF271DBBAB1CF55A41493BE2"
        confidence = "high"

    strings:
        // Core strings
        $hostfxr = "get_hostfxr_path" ascii wide
        $runkey  = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide

        // Split domain (as provided)
        $cat1 = "files.ca" ascii
        $cat2 = "tbox.moe" ascii

        // Networking APIs
        $inet1 = "InternetOpenUrlA" ascii
        $inet2 = "InternetReadFile" ascii

        //mov     [rsp+200h+arg_10], rdi
        //xor     ecx, ecx        ; lpAddress
        //mov     r9d, 4          ; flProtect
        //mov     r8d, 3000h      ; flAllocationType
        //call    cs:VirtualAlloc
        //mov     rdi, rax
        //mov     rcx, rsi        ; hFile
        //test    rax, rax

        $alloc_pattern = { 
           33 C9 41 B9 04 00 00 00 41 B8 00 30 00 00 FF 15 ?? ?? 00 00 48 8B F8 48 8B CE 48 85 C0
        }

        //lea     r9, [rsp+200h+pbDebuggerPresent]
        //mov     r8d, 10000h     ; dwNumberOfBytesToRead
        //mov     rdx, rdi        ; lpBuffer
        //xor     ebx, ebx
        //call    cs:InternetReadFile
        //test    eax, eax

        $read_pattern = {
           4C 8D 4C 24 30 41 B8 00 00 01 00 48 8B D7 33 DB FF 15 ?? ?? 00 00 85 C0
        }

    condition:
	uint16(0) == 0x5A4D and
	        ( $hostfxr or $runkey ) and
            ( $cat1 and $cat2 and $inet1 and $inet2 ) and
            ( $alloc_pattern ) or
            ( $read_pattern ) 
}
import "pe"

rule MAL_Win32_Loader_XorInjector_3C7BD420 : malware loader dropper xor_decoder
{
    meta:
        description         = "Detects a 32-bit C++ loader that XOR decrypts an embedded payload and injects or loads it in memory, using shield and game config markers."
        author              = "IDA AI Malware Analyst (auto-generated draft)"
        date                = "2026-12-30"
        hash                = "3c7bd4208732bccb075780013853696f224cf4442732bc0ef92e7214bfad37df"
        md5                 = "6ba3112e1e1f3fa922e07306301b73a2"
        classification      = "MALWARE"
        malware_type        = "Loader / Dropper"
        confidence          = "97%"
        generalization      = "balanced"
        file_type           = "PE EXE"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s7 = "shield:" ascii // distinctive author string - sub_40C800
        $s8 = ";game:" ascii // distinctive author string - sub_40C8F0

        // XOR decryption loop: sub_40AB40 @ 0x40AB5D (34/35 bytes fixed, 2x in sample)
        $c1 = {
            0F 1F 00           // nop dword ptr [eax]
            8B C2              // mov eax, edx
            8D 7F 04           // lea edi, [edi+4]
            C1 E8 1E           // shr eax, 1Eh
            33 C2              // xor eax, edx
            69 D0 65 89 07 6C  // imul edx, eax, 6C078965h
            03 D6              // add edx, esi
            46                 // inc esi
            89 57 FC           // mov [edi-4], edx
            81 FE 70 02 00 00  // cmp esi, 270h
            72 ??              // jb short loc_40AB60
            5F                 // pop edi
            5E                 // pop esi
        }

        // code injection / in-memory loading: sub_403A30 @ 0x403A3E (30/44 bytes fixed, 1x in sample)
        $c2 = {
            33 C5              // xor eax, ebp
            89 45 ??           // mov [ebp+var_4], eax
            53                 // push ebx
            56                 // push esi
            57                 // push edi
            8B 3D ?? ?? ?? ??  // mov edi, dwProcessId
            8B F2              // mov esi, edx
            85 FF              // test edi, edi
            0F 84 ?? ?? ?? ??  // jz loc_403BDD
            83 7E 10 00        // cmp dword ptr [esi+10h], 0
            0F 84 ?? ?? ?? ??  // jz loc_403BDD
            83 7E 14 07        // cmp dword ptr [esi+14h], 7
            8B C6              // mov eax, esi
            76 ??              // jbe short loc_403A6A
            8B 06              // mov eax, [esi]
        }

        // code injection / in-memory loading: sub_403C00 @ 0x403E21 (33/44 bytes fixed, 1x in sample)
        $c3 = {
            72 ??              // jb short loc_403E39
            8B 50 FC           // mov edx, [eax-4]
            83 C1 23           // add ecx, 23h
            2B C2              // sub eax, edx
            83 C0 FC           // add eax, 0FFFFFFFCh
            83 F8 1F           // cmp eax, 1Fh
            76 ??              // jbe short loc_403E39
            FF 15 ?? ?? ?? ??  // call ds:_invalid_parameter_noinfo_noreturn
            51                 // push ecx
            52                 // push edx
            E8 ?? ?? ?? ??     // call sub_40EA80
            83 C4 08           // add esp, 8
            8B 4D ??           // mov ecx, [ebp+var_8]
            33 C0              // xor eax, eax
            5F                 // pop edi
            5E                 // pop esi
            33 CD              // xor ecx, ebp
            5B                 // pop ebx
        }

        // code injection / in-memory loading: sub_402D10 @ 0x402D1C (15/24 bytes fixed, 2x in sample)
        $c4 = {
            8B F0              // mov esi, eax
            85 F6              // test esi, esi
            74 ??              // jz short loc_402D32
            6A 00              // push 0
            56                 // push esi
            FF 15 ?? ?? ?? ??  // call ds:TerminateProcess
            56                 // push esi
            FF 15 ?? ?? ?? ??  // call ds:CloseHandle
            5E                 // pop esi
            C3                 // retn
        }

    condition:
        uint16(0) == 0x5A4D and
        filesize < 62MB and
        pe.is_pe and not pe.is_dll() and
        (
            not pe.is_signed  // unsigned
            or not for any i in (0 .. pe.number_of_signatures - 1) : ( pe.signatures[i].verified )  // invalid: tampered / corrupt / forged
        ) and
        (
            ( 2 of ($s*) and 1 of ($c*) )
            or 3 of ($c*)
        )
}
