rule DLeonaBoutique2026_Dwmapi_Proxy {
    meta:
        description = "DWM proxy distributed in DLeonaBoutique2026"
    strings:
        $a = "PdfEngine.dll" wide
        $b = "PdfFilter.dll" wide
        $c = "PdfExt.dll" wide
        $d = "DwmExtendFrameIntoClientArea" ascii
        $e = "GetSystemDirectoryW" ascii
        $f = "CreateMutexW" ascii
        $gate = { C7 45 C7 4C 00 6F 00 [10-34] C7 45 CF 6C 00 5C 00 }
    condition:
        uint16(0) == 0x5a4d and filesize < 128KB and all of them
}

rule DLeonaBoutique2026_PdfSearch_Uploader {
    meta:
        description = "PDF-named uploader distributed in DLeonaBoutique2026"
    strings:
        $a = "PdfSearch_CommitPackUpload"
        $b = "SendMultipartFile"
        $c = "PostWithRetry"
        $d = "upload_document"
        $e = "WinHttpWriteData"
    condition:
        uint16(0) == 0x5a4d and all of them
}

rule DLeona_PdfFilter_Coordinator {
    strings:
        $a = "PdfFilter_Apply"
        $b = "PdfPreview_RunScreenshot"
        $c = "PdfSearch_CommitPackUpload"
        $d = "RunSidePasses@filter_side@pdfx@@"
        $e = "RunAuthPass@dc@pdfx@@"
    condition:
        uint16(0) == 0x5a4d and all of them
}
