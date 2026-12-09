# TSL bug details and missing bulb.broker.lifx.co 

python3 lifx_onboard2.py "New_Wifi_name" --dump /tmp/lifx.bin
openssl s_client -connect 172.16.0.1:56700 -legacy_server_connect -cipher 'DEFAULT:@SECLEVEL=0' -quiet < /tmp/lifx.bin
# якщо не з'єднується — те саме з -tls1_2, потім з -tls1
rm /tmp/lifx.bin   # у файлі пароль


log1.txt and log2.txt bug details.