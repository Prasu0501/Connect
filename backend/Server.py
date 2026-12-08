from fastapi import FastAPI, APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
import uuid
import bcrypt
import jwt as pyjwt
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional, Literal
from datetime import datetime, timezone, timedelta


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

JWT_SECRET = os.environ.get('JWT_SECRET', 'change-me')
JWT_ALG = "HS256"
JWT_EXP_HOURS = 24 * 7

app = FastAPI(title="PPSU Connect API")
api_router = APIRouter(prefix="/api")
security = HTTPBearer(auto_error=False)


# ============ MODELS ============
class UserPublic(BaseModel):
    id: str
    name: str
    email: str
    role: Literal["student", "faculty", "admin"]
    identifier: str  # enrollment no. / employee id
    department: Optional[str] = None
    photo: Optional[str] = None
    designation: Optional[str] = None
    semester: Optional[int] = None
    cgpa: Optional[float] = None
    bio: Optional[str] = None
    skills: List[dict] = []
    certifications: List[dict] = []
    achievements: List[str] = []
    portfolio: dict = {}
    interests: List[str] = []
    research_areas: List[str] = []
    publications: List[str] = []
    office_location: Optional[str] = None
    cabin_number: Optional[str] = None
    contact_hours: Optional[str] = None
    availability_status: Optional[str] = None  # available, teaching, meeting, offline
    mentorship_capacity: Optional[int] = None
    profile_completion: int = 0


class LoginRequest(BaseModel):
    identifier: str
    password: str


class LoginResponse(BaseModel):
    token: str
    user: UserPublic


class ProjectModel(BaseModel):
    id: str
    title: str
    description: str
    category: str
    required_skills: List[str]
    team_size: int
    current_members: List[str] = []
    mentor_id: Optional[str] = None
    mentor_name: Optional[str] = None
    status: Literal["proposed", "active", "under_review", "completed"]
    created_by: str
    created_at: str
    open_positions: int = 0


class ProjectCreate(BaseModel):
    title: str
    description: str
    category: str
    required_skills: List[str]
    team_size: int
    mentor_id: Optional[str] = None


class MentorshipRequest(BaseModel):
    id: str
    student_id: str
    student_name: str
    faculty_id: str
    faculty_name: str
    message: str
    status: Literal["pending", "accepted", "declined"]
    created_at: str


class MentorshipCreate(BaseModel):
    faculty_id: str
    message: str


class NotificationModel(BaseModel):
    id: str
    user_id: str
    title: str
    message: str
    type: Literal["info", "success", "warning", "error"]
    read: bool = False
    created_at: str


# ============ HELPERS ============
def hash_password(pwd: str) -> str:
    return bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()


def verify_password(pwd: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pwd.encode(), hashed.encode())
    except Exception:
        return False


def make_token(user_id: str, role: str) -> str:
    payload = {
        "sub": user_id,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXP_HOURS),
    }
    return pyjwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


async def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    if not creds:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = pyjwt.decode(creds.credentials, JWT_SECRET, algorithms=[JWT_ALG])
        user = await db.users.find_one({"id": payload["sub"]}, {"_id": 0, "password": 0})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except pyjwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def calc_completion(u: dict) -> int:
    fields = ["name", "email", "department", "photo", "bio"]
    if u.get("role") == "student":
        fields += ["semester", "cgpa", "skills", "interests", "portfolio"]
    else:
        fields += ["designation", "research_areas", "office_location", "contact_hours"]
    filled = sum(1 for f in fields if u.get(f))
    return int(filled / len(fields) * 100)


# ============ AUTH ROUTES ============
@api_router.post("/auth/login", response_model=LoginResponse)
async def login(req: LoginRequest):
    user = await db.users.find_one({"identifier": req.identifier})
    if not user or not verify_password(req.password, user.get("password", "")):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = make_token(user["id"], user["role"])
    user.pop("password", None)
    user.pop("_id", None)
    user["profile_completion"] = calc_completion(user)
    return {"token": token, "user": UserPublic(**user)}


@api_router.get("/auth/me", response_model=UserPublic)
async def me(current=Depends(get_current_user)):
    current["profile_completion"] = calc_completion(current)
    return UserPublic(**current)


# ============ USER ROUTES ============
@api_router.get("/users", response_model=List[UserPublic])
async def list_users(role: Optional[str] = None, department: Optional[str] = None, current=Depends(get_current_user)):
    q = {}
    if role:
        q["role"] = role
    if department:
        q["department"] = department
    users = await db.users.find(q, {"_id": 0, "password": 0}).to_list(500)
    for u in users:
        u["profile_completion"] = calc_completion(u)
    return [UserPublic(**u) for u in users]


@api_router.get("/users/{user_id}", response_model=UserPublic)
async def get_user(user_id: str, current=Depends(get_current_user)):
    u = await db.users.find_one({"id": user_id}, {"_id": 0, "password": 0})
    if not u:
        raise HTTPException(404, "User not found")
    u["profile_completion"] = calc_completion(u)
    return UserPublic(**u)


@api_router.patch("/users/me")
async def update_me(data: dict, current=Depends(get_current_user)):
    data.pop("id", None)
    data.pop("password", None)
    data.pop("role", None)
    await db.users.update_one({"id": current["id"]}, {"$set": data})
    return {"ok": True}


@api_router.patch("/users/me/availability")
async def update_availability(data: dict, current=Depends(get_current_user)):
    if current["role"] != "faculty":
        raise HTTPException(403, "Faculty only")
    status_val = data.get("status")
    if status_val not in ["available", "teaching", "meeting", "offline"]:
        raise HTTPException(400, "Invalid status")
    await db.users.update_one({"id": current["id"]}, {"$set": {"availability_status": status_val}})
    return {"ok": True, "status": status_val}


# ============ PROJECT ROUTES ============
@api_router.get("/projects", response_model=List[ProjectModel])
async def list_projects(status_filter: Optional[str] = None, current=Depends(get_current_user)):
    q = {}
    if status_filter:
        q["status"] = status_filter
    projects = await db.projects.find(q, {"_id": 0}).to_list(500)
    return [ProjectModel(**p) for p in projects]


@api_router.post("/projects", response_model=ProjectModel)
async def create_project(req: ProjectCreate, current=Depends(get_current_user)):
    mentor_name = None
    if req.mentor_id:
        mentor = await db.users.find_one({"id": req.mentor_id}, {"_id": 0})
        if mentor:
            mentor_name = mentor["name"]
    p = ProjectModel(
        id=str(uuid.uuid4()),
        title=req.title,
        description=req.description,
        category=req.category,
        required_skills=req.required_skills,
        team_size=req.team_size,
        current_members=[current["id"]],
        mentor_id=req.mentor_id,
        mentor_name=mentor_name,
        status="proposed",
        created_by=current["id"],
        created_at=now_iso(),
        open_positions=max(0, req.team_size - 1),
    )
    await db.projects.insert_one(p.model_dump())
    return p


@api_router.post("/projects/{pid}/join")
async def join_project(pid: str, current=Depends(get_current_user)):
    p = await db.projects.find_one({"id": pid}, {"_id": 0})
    if not p:
        raise HTTPException(404, "Project not found")
    if current["id"] in p["current_members"]:
        raise HTTPException(400, "Already joined")
    if len(p["current_members"]) >= p["team_size"]:
        raise HTTPException(400, "Team full")
    await db.projects.update_one(
        {"id": pid},
        {"$push": {"current_members": current["id"]}, "$inc": {"open_positions": -1}},
    )
    return {"ok": True}


@api_router.patch("/projects/{pid}/status")
async def update_project_status(pid: str, data: dict, current=Depends(get_current_user)):
    new_status = data.get("status")
    if new_status not in ["proposed", "active", "under_review", "completed"]:
        raise HTTPException(400, "Invalid status")
    await db.projects.update_one({"id": pid}, {"$set": {"status": new_status}})
    return {"ok": True}


# ============ MENTORSHIP ROUTES ============
@api_router.post("/mentorship", response_model=MentorshipRequest)
async def create_mentorship(req: MentorshipCreate, current=Depends(get_current_user)):
    faculty = await db.users.find_one({"id": req.faculty_id, "role": "faculty"}, {"_id": 0})
    if not faculty:
        raise HTTPException(404, "Faculty not found")
    m = MentorshipRequest(
        id=str(uuid.uuid4()),
        student_id=current["id"],
        student_name=current["name"],
        faculty_id=req.faculty_id,
        faculty_name=faculty["name"],
        message=req.message,
        status="pending",
        created_at=now_iso(),
    )
    await db.mentorship_requests.insert_one(m.model_dump())
    # add notification for faculty
    await db.notifications.insert_one({
        "id": str(uuid.uuid4()),
        "user_id": req.faculty_id,
        "title": "New Mentorship Request",
        "message": f"{current['name']} requested mentorship",
        "type": "info",
        "read": False,
        "created_at": now_iso(),
    })
    return m


@api_router.get("/mentorship", response_model=List[MentorshipRequest])
async def list_mentorship(current=Depends(get_current_user)):
    if current["role"] == "faculty":
        q = {"faculty_id": current["id"]}
    else:
        q = {"student_id": current["id"]}
    docs = await db.mentorship_requests.find(q, {"_id": 0}).to_list(200)
    return [MentorshipRequest(**d) for d in docs]


@api_router.patch("/mentorship/{mid}")
async def update_mentorship(mid: str, data: dict, current=Depends(get_current_user)):
    new_status = data.get("status")
    if new_status not in ["accepted", "declined"]:
        raise HTTPException(400, "Invalid status")
    await db.mentorship_requests.update_one({"id": mid}, {"$set": {"status": new_status}})
    return {"ok": True}


# ============ NOTIFICATIONS ============
@api_router.get("/notifications", response_model=List[NotificationModel])
async def list_notifications(current=Depends(get_current_user)):
    docs = await db.notifications.find({"user_id": current["id"]}, {"_id": 0}).sort("created_at", -1).to_list(50)
    return [NotificationModel(**d) for d in docs]


@api_router.patch("/notifications/{nid}/read")
async def mark_read(nid: str, current=Depends(get_current_user)):
    await db.notifications.update_one({"id": nid, "user_id": current["id"]}, {"$set": {"read": True}})
    return {"ok": True}


# ============ ANALYTICS ============
@api_router.get("/analytics/admin")
async def admin_analytics(current=Depends(get_current_user)):
    if current["role"] != "admin":
        raise HTTPException(403, "Admin only")
    total_students = await db.users.count_documents({"role": "student"})
    total_faculty = await db.users.count_documents({"role": "faculty"})
    departments = await db.users.distinct("department")
    total_departments = len([d for d in departments if d])
    active_projects = await db.projects.count_documents({"status": "active"})
    mentorship_requests = await db.mentorship_requests.count_documents({})

    # Skill trends
    students = await db.users.find({"role": "student"}, {"_id": 0, "skills": 1}).to_list(1000)
    skill_count = {}
    for s in students:
        for sk in s.get("skills", []):
            name = sk.get("name") if isinstance(sk, dict) else sk
            if name:
                skill_count[name] = skill_count.get(name, 0) + 1
    skill_trends = sorted(skill_count.items(), key=lambda x: -x[1])[:8]

    # Faculty availability distribution
    avail = {}
    faculty = await db.users.find({"role": "faculty"}, {"_id": 0, "availability_status": 1}).to_list(500)
    for f in faculty:
        st = f.get("availability_status") or "offline"
        avail[st] = avail.get(st, 0) + 1

    # Department activity (project counts)
    dept_activity = {}
    projects = await db.projects.find({}, {"_id": 0, "category": 1}).to_list(500)
    for p in projects:
        c = p.get("category") or "Other"
        dept_activity[c] = dept_activity.get(c, 0) + 1

    return {
        "stats": {
            "total_students": total_students,
            "total_faculty": total_faculty,
            "total_departments": total_departments,
            "active_projects": active_projects,
            "skills_added": sum(skill_count.values()),
            "mentorship_requests": mentorship_requests,
        },
        "skill_trends": [{"name": n, "count": c} for n, c in skill_trends],
        "faculty_availability": [{"status": k, "count": v} for k, v in avail.items()],
        "department_activity": [{"name": k, "count": v} for k, v in dept_activity.items()],
    }


@api_router.get("/analytics/student")
async def student_analytics(current=Depends(get_current_user)):
    skills = current.get("skills", [])
    verified = sum(1 for s in skills if isinstance(s, dict) and s.get("verified"))
    certs = current.get("certifications", [])
    projects = await db.projects.count_documents({"current_members": current["id"]})
    return {
        "skills_total": len(skills),
        "skills_verified": verified,
        "certifications": len(certs),
        "projects_joined": projects,
        "participation_score": min(100, 30 + projects * 15 + verified * 5),
        "collaboration_score": min(100, 40 + projects * 10),
        "skill_growth_score": min(100, 20 + len(skills) * 8),
    }


# ============ SEED DATA ============
@api_router.post("/seed")
async def seed_data():
    existing = await db.users.count_documents({})
    if existing > 0:
        return {"ok": True, "message": "Already seeded"}

    pwd = hash_password("ppsu123")
    DEPTS = ["Computer Engineering", "Information Technology", "Mechanical", "Electronics & Comm.", "Civil"]
    SKILLS_POOL = ["Python", "React", "Node.js", "Machine Learning", "Data Science", "Java",
                   "C++", "AWS", "Docker", "TensorFlow", "SQL", "MongoDB", "Flutter", "UI/UX", "Cybersecurity"]
    INTERESTS = ["AI Research", "Web Development", "IoT", "Blockchain", "Robotics", "Cloud Computing"]
    PHOTOS_STUDENT = [
        "https://images.unsplash.com/photo-1494790108377-be9c29b29330?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1438761681033-6461ffad8d80?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1500648767791-00dcc994a43e?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1506794778202-cad84cf45f1d?w=200&h=200&fit=crop&q=80",
    ]
    PHOTOS_FACULTY = [
        "https://images.unsplash.com/photo-1560250097-0b93528c311a?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1573496359142-b8d87734a5a2?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1622253692010-333f2da6031d?w=200&h=200&fit=crop&q=80",
        "https://images.unsplash.com/photo-1580489944761-15a19d654956?w=200&h=200&fit=crop&q=80",
    ]
    STUDENTS = [
        ("Rishabh Sharma", "PPSU2021CE001", 0),
        ("Anika Patel", "PPSU2021IT002", 1),
        ("Karan Mehta", "PPSU2022CE003", 2),
        ("Priya Singh", "PPSU2021IT004", 3),
        ("Aditya Verma", "PPSU2022ME005", 4),
        ("Sneha Reddy", "PPSU2021CE006", 5),
        ("Rahul Iyer", "PPSU2022EC007", 0),
        ("Divya Nair", "PPSU2021CE008", 1),
    ]
    FACULTY = [
        ("Dr. Rajesh Kulkarni", "EMP-F101", "Professor & HoD", "Computer Engineering", 0, "available"),
        ("Dr. Meera Joshi", "EMP-F102", "Associate Professor", "Information Technology", 1, "teaching"),
        ("Dr. Arvind Desai", "EMP-F103", "Assistant Professor", "Computer Engineering", 2, "meeting"),
        ("Dr. Kavita Rao", "EMP-F104", "Professor", "Electronics & Comm.", 3, "available"),
        ("Dr. Sanjay Pillai", "EMP-F105", "Associate Professor", "Mechanical", 0, "offline"),
        ("Dr. Neha Bhatt", "EMP-F106", "Assistant Professor", "Civil", 1, "available"),
    ]

    users = []
    # Admin
    users.append({
        "id": str(uuid.uuid4()),
        "name": "Admin Office",
        "email": "admin@ppsu.ac.in",
        "identifier": "ADMIN-001",
        "password": pwd,
        "role": "admin",
        "department": "Administration",
        "photo": "https://images.unsplash.com/photo-1519085360753-af0119f7cbe7?w=200&h=200&fit=crop&q=80",
        "designation": "System Administrator",
        "bio": "PPSU Connect Administrator overseeing the platform.",
        "skills": [],
        "certifications": [],
        "achievements": [],
        "portfolio": {},
        "interests": [],
        "research_areas": [],
        "publications": [],
    })

    import random
    random.seed(42)
    for i, (name, ident, pi) in enumerate(STUDENTS):
        dept = DEPTS[i % len(DEPTS)]
        skl = random.sample(SKILLS_POOL, 4)
        users.append({
            "id": str(uuid.uuid4()),
            "name": name,
            "email": f"{ident.lower()}@ppsu.ac.in",
            "identifier": ident,
            "password": pwd,
            "role": "student",
            "department": dept,
            "photo": PHOTOS_STUDENT[pi],
            "semester": random.choice([3, 5, 7]),
            "cgpa": round(random.uniform(7.5, 9.6), 2),
            "bio": f"{dept} student passionate about innovation and research.",
            "skills": [{"name": s, "level": random.choice(["Beginner", "Intermediate", "Advanced"]),
                        "verified": random.choice([True, False])} for s in skl],
            "certifications": [
                {"name": "AWS Cloud Practitioner", "issuer": "Amazon", "year": 2024},
                {"name": "Google Data Analytics", "issuer": "Google", "year": 2025},
            ][:random.randint(1, 2)],
            "achievements": ["Dean's List 2024", "Hackathon Winner – CodeFest 2024"][:random.randint(1, 2)],
            "portfolio": {
                "github": f"https://github.com/{ident.lower()}",
                "linkedin": f"https://linkedin.com/in/{ident.lower()}",
                "website": "",
            },
            "interests": random.sample(INTERESTS, 2),
        })

    for i, (name, ident, des, dept, pi, stat) in enumerate(FACULTY):
        users.append({
            "id": str(uuid.uuid4()),
            "name": name,
            "email": f"{ident.lower()}@ppsu.ac.in",
            "identifier": ident,
            "password": pwd,
            "role": "faculty",
            "department": dept,
            "photo": PHOTOS_FACULTY[pi],
            "designation": des,
            "bio": f"{des} at {dept} with research focus on emerging technologies.",
            "research_areas": random.sample(["Machine Learning", "Computer Vision", "NLP",
                                              "IoT Systems", "Renewable Energy", "Structural Analysis"], 3),
            "publications": [
                "Adaptive Learning in Distributed Systems – IEEE 2024",
                "Computer Vision for Smart Campus – Springer 2023",
            ],
            "office_location": f"Block {chr(65 + i)}, Floor {random.randint(1, 4)}",
            "cabin_number": f"C-{200 + i}",
            "contact_hours": "Mon-Fri 2:00 PM – 4:00 PM",
            "availability_status": stat,
            "mentorship_capacity": random.randint(3, 8),
            "skills": [],
            "certifications": [],
            "achievements": [],
            "portfolio": {},
            "interests": [],
        })

    await db.users.insert_many(users)

    # Seed projects
    student_ids = [u["id"] for u in users if u["role"] == "student"]
    faculty_users = [u for u in users if u["role"] == "faculty"]
    projects_data = [
        ("Smart Campus IoT Network", "Deploy a network of IoT sensors across campus for real-time monitoring of resources and security.", "Computer Engineering", ["IoT", "Python", "MongoDB"], 4, "active"),
        ("AI-Driven Student Mentor Chatbot", "Build a chatbot using LLMs to provide academic guidance to students 24/7.", "Information Technology", ["Machine Learning", "Python", "React"], 3, "proposed"),
        ("Renewable Energy Optimization", "Analyze and optimize energy consumption patterns of the campus solar grid using ML.", "Electronics & Comm.", ["Data Science", "TensorFlow", "Python"], 5, "active"),
        ("Library Management Redesign", "Modernize the university library management system with a mobile-first interface.", "Information Technology", ["React", "Node.js", "MongoDB"], 4, "under_review"),
        ("Autonomous Lab Inventory Bot", "Robotics-based autonomous inventory checker for engineering labs.", "Mechanical", ["C++", "Java", "Machine Learning"], 4, "active"),
        ("PPSU Alumni Network Portal", "Engagement portal for alumni–student mentorship and career guidance.", "Computer Engineering", ["React", "Node.js", "SQL"], 5, "completed"),
        ("Structural Health Monitoring", "Sensor-based monitoring system for campus infrastructure integrity.", "Civil", ["IoT", "Data Science", "Python"], 3, "proposed"),
    ]
    pdocs = []
    for i, (title, desc, cat, sk, ts, st) in enumerate(projects_data):
        mentor = faculty_users[i % len(faculty_users)]
        members = random.sample(student_ids, min(random.randint(1, ts - 1), len(student_ids)))
        pdocs.append({
            "id": str(uuid.uuid4()),
            "title": title,
            "description": desc,
            "category": cat,
            "required_skills": sk,
            "team_size": ts,
            "current_members": members,
            "mentor_id": mentor["id"],
            "mentor_name": mentor["name"],
            "status": st,
            "created_by": members[0] if members else student_ids[0],
            "created_at": now_iso(),
            "open_positions": max(0, ts - len(members)),
        })
    await db.projects.insert_many(pdocs)

    # Seed notifications for Rishabh (first student)
    rishabh = users[1]
    notifs = [
        {"title": "Welcome to PPSU Connect", "message": "Your profile has been activated.", "type": "success"},
        {"title": "New Project Match", "message": "Smart Campus IoT Network matches your skills.", "type": "info"},
        {"title": "Mentor Available", "message": "Dr. Rajesh Kulkarni is available for consultation.", "type": "info"},
    ]
    for n in notifs:
        await db.notifications.insert_one({
            "id": str(uuid.uuid4()),
            "user_id": rishabh["id"],
            "title": n["title"],
            "message": n["message"],
            "type": n["type"],
            "read": False,
            "created_at": now_iso(),
        })

    return {"ok": True, "users": len(users), "projects": len(pdocs)}


@api_router.get("/")
async def root():
    return {"message": "PPSU Connect API", "version": "1.0"}


app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


@app.on_event("startup")
async def startup_event():
    try:
        # Auto-seed on startup if empty
        if await db.users.count_documents({}) == 0:
            from fastapi.testclient import TestClient  # noqa
            logger.info("Auto-seeding database...")
            await seed_data()
            logger.info("Seed complete.")
    except Exception as e:
        logger.warning(f"Startup seed skipped: {e}")


@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
