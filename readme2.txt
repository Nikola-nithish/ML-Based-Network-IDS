Demonstration / Live Working command order 

1 . sudo /opt/zeek/bin/zeek -C -i wlp1s0 LogAscii::use_json=T ( only feed conn.log file that collects the live network logs to the model from this zeek command ) 

2 . python3 app.py ( This runs the whole backend , including the model and the web app dashboard , getting the whole system to live) 

3 . Simulate or Attack the Host via raspberry pi or other computer 