import http.client
import threading
import unittest
from urllib.parse import urlencode

from server import AuthServer, Settings


class AuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        settings = Settings.from_credentials("admin", "TesteSeguro123!", False)
        cls.server = AuthServer(("127.0.0.1", 0), settings)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection(*self.server.server_address)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        result = response.status, response.getheaders(), response.read()
        connection.close()
        return result

    def test_site_is_not_returned_without_a_login_grant(self):
        status, _, body = self.request("GET", "/")

        self.assertEqual(status, 200)
        self.assertIn(b"Acesso administrativo", body)
        self.assertNotIn(b"Do primeiro croqui", body)

    def test_valid_login_grants_one_page_load_then_requires_login_again(self):
        body = urlencode({"username": "admin", "password": "TesteSeguro123!"})
        status, headers, _ = self.request(
            "POST",
            "/login",
            body,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )

        self.assertEqual(status, 303)
        set_cookie = next(value for name, value in headers if name.lower() == "set-cookie")
        self.assertIn("Max-Age=60", set_cookie)
        cookie = set_cookie
        cookie_pair = cookie.split(";", 1)[0]
        status, page_headers, page = self.request(
            "GET", "/", headers={"Cookie": cookie_pair}
        )
        self.assertEqual(status, 200)
        self.assertIn(b"Do primeiro croqui", page)
        self.assertIn("Max-Age=0", next(
            value for name, value in page_headers if name.lower() == "set-cookie"
        ))

        status, _, page = self.request(
            "GET", "/", headers={"Cookie": cookie_pair}
        )
        self.assertEqual(status, 200)
        self.assertIn(b"Acesso administrativo", page)

        status, logout_headers, _ = self.request(
            "POST", "/logout", headers={"Cookie": cookie_pair}
        )
        self.assertEqual(status, 303)
        self.assertIn("Max-Age=0", next(
            value for name, value in logout_headers if name.lower() == "set-cookie"
        ))

    def test_invalid_login_does_not_create_a_login_grant(self):
        body = urlencode({"username": "admin", "password": "senha-incorreta"})
        status, headers, response_body = self.request(
            "POST",
            "/login",
            body,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )

        self.assertEqual(status, 401)
        self.assertIn(b"Usu\xc3\xa1rio ou senha incorretos.", response_body)
        self.assertFalse(any(name.lower() == "set-cookie" for name, _ in headers))


if __name__ == "__main__":
    unittest.main()
