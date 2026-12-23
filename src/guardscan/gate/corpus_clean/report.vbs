Option Explicit
Dim fso, folder, file, total
Set fso = CreateObject("Scripting.FileSystemObject")
Set folder = fso.GetFolder("C:\Reports")
total = 0
For Each file In folder.Files
    total = total + file.Size
Next
WScript.Echo "Reports use " & Round(total / 1048576, 1) & " MB"
