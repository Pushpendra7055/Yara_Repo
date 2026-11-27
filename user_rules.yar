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


rule MAL_Win32_Ransomware_53EEDDC2 : malware ransomware
{
    meta:
        description    = "Detects Go Ransomware sample 1271E4D3D5D82645DC2AC452205AD97B.fil via author strings and patterns from main.Suicide, main.Steal, main.getGeckoCookies, main.getDiscord"
        author         = "Pushpendra"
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
        author              = "IDA AI Malware Analyst (auto-generated draft)"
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

rule MAL_Win64_Ransomware_MAL_Win64_Ransomware_Likely_A_F01869A5 : malware ransomware_mal_win64_ransomwar
{
    meta:
        description         = "Detects c/c++ Ransomware \x14 MAL Win64 Ransomware Likely Asyncrat Dcrat F01869a5 (family code rule) sample 4035747FCFDC6C265724E80E817D818D.fil via author strings and patterns from sub_1800C57E0, sub_1800D97F0"
        author              = "IDA AI Malware Analyst (auto-generated draft)"
        date                = "2026-11-27"
        hash                = "f01869a54a15875200a96be45a08e34f04d33eec5af35027de38f16688fdde1c"
        md5                 = "4035747fcfdc6c265724e80e817d818d"
        classification      = "MALWARE"
        malware_type        = "Ransomware \x14 MAL Win64 Ransomware Likely Asyncrat Dcrat F01869a5 (family code rule)"
        confidence          = "97%"
        family_hint         = "MAL Win64 Ransomware Likely Asyncrat Dcrat F01869a5 (your rule MAL_Win64_Ransomware_likely_AsyncRAT_DcRAT_F01869A5 (user_rules.yar))"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" ascii // distinctive author string - sub_1801349F0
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
        filesize < 23MB and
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

rule MAL_Win64_Loader_Dropper_18CCA867 : malware loader_dropper
{
    meta:
        description         = "Detects c/c++ Loader / Dropper sample D83E95F36416A52332B3D19448C7B181 via author strings and patterns from sub_18010CC5C, sub_18010B150, sub_18010CFCC"
        author              = "IDA AI Malware Analyst (auto-generated draft)"
        date                = "2026-11-27"
        hash                = "18cca86737df65fc8d75d6fcbdd8798dc164fa97afc483058665fb3e724e3b5a"
        md5                 = "d83e95f36416a52332b3d19448c7b181"
        classification      = "MALWARE"
        malware_type        = "Loader / Dropper"
        confidence          = "78%"
        generalization      = "balanced"
        file_type           = "PE DLL"
        signature           = "sample: unsigned - no embedded signature (TRUST_E_NOSIGNATURE)"
        signature_condition = "matches only unsigned, invalid-signed or revoked/untrusted-signed files"
        note                = "Draft from static analysis - tune and test against clean files before deployment"

    strings:
        // Distinctive strings referenced by the sample's own code
        $s1 = "~EeA]ASaQKNN]QsZ-.0:D" ascii // distinctive author string - sub_18010B390
        $s2 = "~EqAQTBRmJ_IlOQ\\%21C" ascii // distinctive author string - sub_18010B430
        $s3 = "~EaV@|XQWKWZHTQQ" ascii // distinctive author string - sub_18010B460
        $s4 = "-> %s has been unhooked !" ascii // distinctive author string - sub_18010B150
        $s5 = "uI[GdGYT]JI;" ascii // distinctive author string - sub_18010C580
        $s6 = "]B[VLPU" ascii // distinctive author string - sub_18010C390

        // code injection / in-memory loading: sub_18010CC5C @ 0x18010CF30 (40/44 bytes fixed, 1x in sample)
        $c1 = {
            41 0F B6 4C 11 30  // movzx ecx, byte ptr [r9+rdx+30h]
            48 03 4A 10        // add rcx, [rdx+10h]
            EB ??              // jmp short loc_18010CED7
            45 84 C5           // test r13b, r8b
            74 ??              // jz short loc_18010CF4D
            48 8B 0A           // mov rcx, [rdx]
            48 8D 41 FB        // lea rax, [rcx-5]
            4C 3B D0           // cmp r10, rax
            74 ??              // jz short loc_18010CED7
            44 8B 42 24        // mov r8d, [rdx+24h]
            8B CB              // mov ecx, ebx
            41 83 E0 0F        // and r8d, 0Fh
            76 ??              // jbe short loc_18010CF72
            44 8B C9           // mov r9d, ecx
        }

        // code injection / in-memory loading: sub_18010B150 @ 0x18010B1E1 (31/37 bytes fixed, 1x in sample)
        $c2 = {
            FF C0           // inc eax
            89 44 24 ??     // mov [rsp+78h+var_48], eax
            83 7C 24 ?? 04  // cmp [rsp+78h+var_48], 4
            7D ??           // jge short loc_18010B20C
            48 63 44 24 ??  // movsxd rax, [rsp+78h+var_48]
            8B 4C 24 ??     // mov ecx, [rsp+78h+var_48]
            83 C1 04        // add ecx, 4
            48 63 C9        // movsxd rcx, ecx
            48 8B 54 24 ??  // mov rdx, [rsp+78h+var_38]
            0F B6 04 02     // movzx eax, byte ptr [rdx+rax]
        }

        // code injection / in-memory loading: sub_18010CFCC @ 0x18010CFDF (34/41 bytes fixed, 1x in sample)
        $c3 = {
            48 8B D9           // mov rbx, rcx
            74 ??              // jz short loc_18010D035
            33 FF              // xor edi, edi
            39 79 0C           // cmp [rcx+0Ch], edi
            76 ??              // jbe short loc_18010D023
            48 8B 03           // mov rax, [rbx]
            44 8B 04 B8        // mov r8d, [rax+rdi*4]
            45 85 C0           // test r8d, r8d
            74 ??              // jz short loc_18010D01C
            33 D2              // xor edx, edx
            8D 4A 5A           // lea ecx, [rdx+5Ah]
            FF 15 ?? ?? ?? ??  // call cs:OpenThread
            48 8B F0           // mov rsi, rax
            48 85 C0           // test rax, rax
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
            ( 4 of ($s*) and 1 of ($c*) )
            or 2 of ($c*)
        )
}
