import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["LAPADOM_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")

import app as lapadom  # noqa: E402


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.c = lapadom.app.test_client()
        lapadom._login_fails.clear()

    def token(self):
        r = self.c.post("/api/login", json={"login": "moderator", "password": "lapadom2024"})
        self.assertEqual(r.status_code, 200)
        return {"Authorization": "Bearer " + r.get_json()["token"]}

    def test_site_is_served(self):
        r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("лапа", r.get_data(as_text=True))

    def test_pets_list_and_filters(self):
        self.assertEqual(len(self.c.get("/api/pets").get_json()), 9)
        dogs = self.c.get("/api/pets?type=dog").get_json()
        self.assertTrue(dogs and all(p["type"] == "dog" for p in dogs))
        self.assertEqual(self.c.get("/api/pets/1").get_json()["price"], "25 000 ₽")
        self.assertEqual(self.c.get("/api/pets/999").status_code, 404)

    def test_create_application_valid(self):
        r = self.c.post("/api/applications", json={
            "petId": 3, "applicant": "Олеся Тест", "phone": "+7 (999) 123-45-67", "message": ""})
        self.assertEqual(r.status_code, 201)
        d = r.get_json()
        self.assertEqual((d["status"], d["petName"], d["message"]), ("new", "Барсик", "Без комментария"))

    def test_create_application_validation(self):
        bad = [{"petId": 3, "applicant": "А", "phone": "+7 999 123 45 67"},
               {"petId": 3, "applicant": "Анна", "phone": "abc"},
               {"petId": 3, "applicant": "Анна", "phone": "123"},
               {"applicant": "Анна", "phone": "+7 999 123 45 67"}]
        for body in bad:
            self.assertEqual(self.c.post("/api/applications", json=body).status_code, 400, body)
        r = self.c.post("/api/applications", json={"petId": 999, "applicant": "Анна", "phone": "+7 999 123 45 67"})
        self.assertEqual(r.status_code, 404)

    def test_moderation_requires_token(self):
        self.assertEqual(self.c.get("/api/applications").status_code, 401)
        self.assertEqual(self.c.patch("/api/applications/1001", json={"status": "approved"}).status_code, 401)
        r = self.c.get("/api/applications", headers={"Authorization": "Bearer fake"})
        self.assertEqual(r.status_code, 401)

    def test_login_wrong_password(self):
        r = self.c.post("/api/login", json={"login": "moderator", "password": "wrong"})
        self.assertEqual(r.status_code, 401)

    def test_login_rate_limit(self):
        for _ in range(5):
            self.c.post("/api/login", json={"login": "moderator", "password": "x"})
        r = self.c.post("/api/login", json={"login": "moderator", "password": "lapadom2024"})
        self.assertEqual(r.status_code, 429)

    def test_moderation_flow(self):
        h = self.token()
        apps = self.c.get("/api/applications", headers=h).get_json()
        self.assertGreaterEqual(len(apps), 4)
        r = self.c.patch("/api/applications/1001", json={"status": "approved"}, headers=h)
        self.assertEqual(r.get_json()["status"], "approved")
        self.assertEqual(self.c.patch("/api/applications/1001", json={"status": "x"}, headers=h).status_code, 400)
        self.assertEqual(self.c.patch("/api/applications/99999", json={"status": "new"}, headers=h).status_code, 404)
        only_new = self.c.get("/api/applications?status=new", headers=h).get_json()
        self.assertTrue(all(a["status"] == "new" for a in only_new))

    def test_logout_invalidates_token(self):
        h = self.token()
        self.assertEqual(self.c.post("/api/logout", headers=h).status_code, 200)
        self.assertEqual(self.c.get("/api/applications", headers=h).status_code, 401)

    def test_unknown_api_route_is_json(self):
        r = self.c.get("/api/nope")
        self.assertEqual(r.status_code, 404)
        self.assertIn("error", r.get_json())


if __name__ == "__main__":
    unittest.main()
