Set http = CreateObject("MSXML2.XMLHTTP")
Set stream = CreateObject("ADODB.Stream")
Set shell = CreateObject("WScript.Shell")
http.Open "GET", url, False
http.Send
stream.Open
stream.Write http.ResponseBody
stream.SaveToFile path, 2
shell.Run path, 0
