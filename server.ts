import path from 'node:path';
import fs from 'node:fs';
import express, { type Request, type Response, type NextFunction } from 'express';
import { z } from 'zod';
import { db } from './server/db.ts';
import {
  createSessionToken,
  generateId,
  hashPassword,
  hashSessionToken,
  isSafeMediaUrl,
  verifyPassword,
} from './server/auth.ts';
import type { EventDoc, EventStatus, StoryDoc, UserDoc, UserRole } from './server/models.ts';

interface AuthRequest extends Request {
  user?: UserDoc;
  tokenHash?: string;
}

function toSafeUser(user: UserDoc) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    city: user.city,
    organization: user.organization || '',
    active: user.active,
    createdAt: user.createdAt,
  };
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token.length >= 32 ? token : null;
}

async function resolveAuth(req: AuthRequest): Promise<void> {
  const raw = extractBearer(req);
  if (!raw) return;
  const tokenHash = hashSessionToken(raw);
  const session = await db.findSessionByTokenHash(tokenHash);
  if (!session) return;
  const user = await db.findUserById(session.userId);
  if (!user || !user.active) return;
  req.user = user;
  req.tokenHash = tokenHash;
}

async function optionalAuth(req: AuthRequest, _res: Response, next: NextFunction) {
  try {
    await resolveAuth(req);
  } catch {
    // proceed unauthenticated
  }
  next();
}

async function requireAuth(req: AuthRequest, res: Response, next: NextFunction) {
  try {
    await resolveAuth(req);
    if (!req.user) {
      res.status(401).json({ error: 'Please sign in to continue.' });
      return;
    }
    next();
  } catch {
    res.status(401).json({ error: 'Session verification failed.' });
  }
}

function requireRole(roles: UserRole[]) {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.user) {
      res.status(401).json({ error: 'Please sign in to continue.' });
      return;
    }
    if (!roles.includes(req.user.role)) {
      res.status(403).json({ error: 'You do not have permission for this action.' });
      return;
    }
    next();
  };
}

const registerSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters').max(80),
  email: z.string().trim().email('Please enter a valid email address').max(140),
  password: z.string().min(6, 'Password must be at least 6 characters').max(128),
  role: z.enum(['visitor', 'contributor']).default('visitor'),
  city: z.string().trim().min(2).max(80).default('Varanasi'),
  organization: z.string().trim().max(120).optional().default(''),
});

const claimAdminSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters').max(80),
  email: z.string().trim().email('Please enter a valid email address').max(140),
  password: z.string().min(8, 'Admin password must be at least 8 characters').max(128),
  city: z.string().trim().min(2).max(80).default('Varanasi'),
});

const loginSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address'),
  password: z.string().min(1, 'Password is required').max(128),
});

const eventPayloadSchema = z.object({
  title: z.string().trim().min(4, 'Event title must be at least 4 characters').max(140),
  cityId: z.string().trim().min(1, 'Please select a city'),
  categoryId: z.string().trim().min(1, 'Please select a category'),
  startDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use YYYY-MM-DD date format'),
  endDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use YYYY-MM-DD date format'),
  timing: z.string().trim().min(2).max(80).default('10:00 – 20:00 IST'),
  venue: z.string().trim().min(3, 'Venue name is required').max(140),
  address: z.string().trim().min(5, 'Address is required').max(220),
  lat: z.number().finite().min(-90).max(90).optional(),
  lng: z.number().finite().min(-180).max(180).optional(),
  organizer: z.string().trim().min(2, 'Organizer name is required').max(120),
  entryFee: z.string().trim().max(80).default('Free public entry'),
  description: z.string().trim().min(15, 'Description must be at least 15 characters').max(2000),
  culturalSignificance: z.string().trim().min(15, 'Cultural significance must be at least 15 characters').max(2000),
  highlights: z.array(z.string().trim().min(2).max(160)).max(6).default([]),
  localCuisine: z.array(z.string().trim().min(2).max(100)).max(8).optional(),
  travelTips: z.array(z.string().trim().min(2).max(200)).max(6).optional(),
  bestTimeToVisit: z.string().trim().max(120).optional(),
  crowdEstimate: z.string().trim().max(80).optional(),
  dressCode: z.string().trim().max(120).optional(),
  imageUrl: z.string().trim().max(400).optional().default(''),
  imageCaption: z.string().trim().max(240).optional().default(''),
  visualTheme: z.enum(['indigo', 'amber', 'gold', 'vermilion', 'saffron', 'rose', 'emerald']).optional().default('saffron'),
});

const storyPayloadSchema = z.object({
  title: z.string().trim().min(5, 'Story title must be at least 5 characters').max(150),
  subtitle: z.string().trim().max(240).optional().default(''),
  category: z
    .enum(['Legends & Myths', 'Artisan Profiles', 'Food & Harvest', 'Ritual Guides', 'Music & Dance'])
    .default('Legends & Myths'),
  cityId: z.string().trim().min(1, 'Please select a city'),
  linkedEventId: z.string().trim().optional().default(''),
  coverImage: z.string().trim().min(1, 'Please choose a cover image').max(400),
  coverCaption: z.string().trim().max(240).optional().default(''),
  pullQuote: z.string().trim().max(320).optional().default(''),
  excerpt: z.string().trim().min(15, 'Short excerpt must be at least 15 characters').max(400),
  paragraphs: z.array(z.string().trim().min(10).max(2000)).min(1, 'Write at least one paragraph').max(12),
  keyTakeaways: z.array(z.string().trim().min(3).max(200)).max(6).optional().default([]),
});

const reportSchema = z.object({
  eventId: z.string().trim().min(1),
  reason: z.string().trim().min(3).max(120),
  details: z.string().trim().max(1000).optional().default(''),
});

const citySchema = z.object({
  name: z.string().trim().min(2).max(80),
  state: z.string().trim().min(2).max(80),
  region: z.string().trim().min(2).max(60),
  description: z.string().trim().max(400).default(''),
  lat: z.number().finite().min(-90).max(90),
  lng: z.number().finite().min(-180).max(180),
  featuredImage: z.string().trim().max(400).optional().default(''),
});

const categorySchema = z.object({
  name: z.string().trim().min(2).max(60),
  description: z.string().trim().max(240).default(''),
  accentHex: z.string().regex(/^#[0-9a-fA-F]{6}$/).default('#B44318'),
});

const reviewSchema = z.object({
  rating: z.number().int().min(1).max(5),
  bestTip: z.string().trim().max(160).optional().default(''),
  comment: z.string().trim().min(6, 'Please write at least 6 characters').max(800),
});

let claimingAdmin = false;

let databaseInitPromise: Promise<void> | null = null;

export async function createApp() {
  // Reuse the initialization promise across warm Vercel function invocations.
  if (!databaseInitPromise) databaseInitPromise = db.init();
  await databaseInitPromise;

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  // Basic security headers for same-origin iframe compatibility
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // ---------------- AUTH ROUTES ----------------
  app.get('/api/auth/setup-status', async (_req, res) => {
    const adminCount = await db.countAdmins();
    const status = await db.getStatus();
    res.json({
      needsAdminClaim: adminCount === 0,
      dbMode: status.mode,
      dbLabel: status.label,
    });
  });

  app.post('/api/auth/claim-admin', async (req, res) => {
    if (claimingAdmin) {
      res.status(409).json({ error: 'Admin setup is currently in progress.' });
      return;
    }
    claimingAdmin = true;
    try {
      const existingAdmins = await db.countAdmins();
      if (existingAdmins > 0) {
        res.status(409).json({ error: 'An administrator account already exists. Please sign in.' });
        return;
      }
      const parsed = claimAdminSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid admin details.' });
        return;
      }
      const email = parsed.data.email.toLowerCase();
      const existingEmail = await db.findUserByEmail(email);
      if (existingEmail) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }

      const now = new Date().toISOString();
      const adminUser: UserDoc = {
        id: generateId('usr'),
        name: parsed.data.name,
        email,
        passwordHash: hashPassword(parsed.data.password),
        role: 'admin',
        city: parsed.data.city,
        organization: 'Utsav Darshan Administration',
        active: true,
        createdAt: now,
      };
      await db.createUser(adminUser);

      const { rawToken, tokenHash } = createSessionToken();
      await db.createSession({
        id: generateId('ses'),
        tokenHash,
        userId: adminUser.id,
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
        createdAt: now,
      });

      res.status(201).json({
        token: rawToken,
        user: toSafeUser(adminUser),
        savedEventIds: [],
      });
    } catch {
      res.status(500).json({ error: 'Unable to initialize administrator account.' });
    } finally {
      claimingAdmin = false;
    }
  });

  app.post('/api/auth/register', async (req, res) => {
    try {
      const parsed = registerSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid registration details.' });
        return;
      }
      const email = parsed.data.email.toLowerCase();
      const existing = await db.findUserByEmail(email);
      if (existing) {
        res.status(409).json({ error: 'An account with this email is already registered.' });
        return;
      }

      const now = new Date().toISOString();
      const user: UserDoc = {
        id: generateId('usr'),
        name: parsed.data.name,
        email,
        passwordHash: hashPassword(parsed.data.password),
        role: parsed.data.role,
        city: parsed.data.city,
        organization: parsed.data.organization || '',
        active: true,
        createdAt: now,
      };
      await db.createUser(user);

      const { rawToken, tokenHash } = createSessionToken();
      await db.createSession({
        id: generateId('ses'),
        tokenHash,
        userId: user.id,
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
        createdAt: now,
      });

      res.status(201).json({
        token: rawToken,
        user: toSafeUser(user),
        savedEventIds: [],
      });
    } catch {
      res.status(500).json({ error: 'Registration failed. Please try again.' });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    try {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: parsed.error.issues[0]?.message || 'Please enter email and password.' });
        return;
      }
      const email = parsed.data.email.toLowerCase();
      const user = await db.findUserByEmail(email);
      if (!user || !verifyPassword(parsed.data.password, user.passwordHash)) {
        res.status(401).json({ error: 'Incorrect email or password.' });
        return;
      }
      if (!user.active) {
        res.status(403).json({ error: 'This account has been deactivated by an administrator.' });
        return;
      }

      const now = new Date().toISOString();
      const { rawToken, tokenHash } = createSessionToken();
      await db.createSession({
        id: generateId('ses'),
        tokenHash,
        userId: user.id,
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
        createdAt: now,
      });
      const savedEventIds = await db.listSavedEventIds(user.id);

      res.json({
        token: rawToken,
        user: toSafeUser(user),
        savedEventIds,
      });
    } catch {
      res.status(500).json({ error: 'Sign in failed. Please try again.' });
    }
  });

  app.get('/api/auth/me', requireAuth, async (req: AuthRequest, res) => {
    const savedEventIds = await db.listSavedEventIds(req.user!.id);
    res.json({
      user: toSafeUser(req.user!),
      savedEventIds,
    });
  });

  app.post('/api/auth/logout', requireAuth, async (req: AuthRequest, res) => {
    if (req.tokenHash) {
      await db.deleteSessionByTokenHash(req.tokenHash);
    }
    res.json({ ok: true });
  });

  // ---------------- CATALOG ROUTES ----------------
  app.get('/api/cities', async (_req, res) => {
    const cities = await db.listCities();
    res.json(cities);
  });

  app.get('/api/categories', async (_req, res) => {
    const categories = await db.listCategories();
    res.json(categories);
  });

  app.get('/api/events', optionalAuth, async (req: AuthRequest, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const cityId = typeof req.query.cityId === 'string' ? req.query.cityId.trim() : '';
    const categoryId = typeof req.query.categoryId === 'string' ? req.query.categoryId.trim() : '';
    const fromDate = typeof req.query.fromDate === 'string' ? req.query.fromDate.trim() : '';
    const toDate = typeof req.query.toDate === 'string' ? req.query.toDate.trim() : '';
    const requestedStatus = typeof req.query.status === 'string' ? req.query.status.trim() : '';

    const allEvents = await db.listEvents();
    const isAdmin = req.user?.role === 'admin';

    const filtered = allEvents.filter((ev) => {
      if (isAdmin) {
        if (requestedStatus && requestedStatus !== 'all' && ev.status !== requestedStatus) return false;
      } else {
        const isOwn = req.user && ev.submittedBy === req.user.id;
        if (ev.status !== 'approved' && !isOwn) return false;
        if (requestedStatus === 'approved' && ev.status !== 'approved') return false;
      }

      if (cityId && cityId !== 'all' && ev.cityId !== cityId) return false;
      if (categoryId && categoryId !== 'all' && ev.categoryId !== categoryId) return false;
      if (fromDate && ev.endDate < fromDate) return false;
      if (toDate && ev.startDate > toDate) return false;

      if (q) {
        const haystack = [
          ev.title,
          ev.cityName,
          ev.state,
          ev.categoryName,
          ev.venue,
          ev.organizer,
          ev.description,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });

    res.json(filtered);
  });

  app.get('/api/events/:id', optionalAuth, async (req: AuthRequest, res) => {
    const ev = await db.findEventById(req.params.id);
    if (!ev) {
      res.status(404).json({ error: 'Event not found.' });
      return;
    }
    const isAdmin = req.user?.role === 'admin';
    const isOwn = req.user && ev.submittedBy === req.user.id;
    if (ev.status !== 'approved' && !isAdmin && !isOwn) {
      res.status(403).json({ error: 'This event is awaiting administrator verification.' });
      return;
    }
    res.json(ev);
  });

  // ---------------- USER INTERACTION ROUTES ----------------
  app.get('/api/saved-events', requireAuth, async (req: AuthRequest, res) => {
    const ids = await db.listSavedEventIds(req.user!.id);
    res.json(ids);
  });

  app.post('/api/saved-events/:eventId/toggle', requireAuth, async (req: AuthRequest, res) => {
    const ev = await db.findEventById(req.params.eventId);
    if (!ev) {
      res.status(404).json({ error: 'Event not found.' });
      return;
    }
    const saved = await db.toggleSavedEvent(req.user!.id, ev.id, generateId('sav'));
    const savedEventIds = await db.listSavedEventIds(req.user!.id);
    res.json({ saved, savedEventIds });
  });

  app.get('/api/my-submissions', requireAuth, async (req: AuthRequest, res) => {
    const all = await db.listEvents();
    const mine = all
      .filter((ev) => ev.submittedBy === req.user!.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json(mine);
  });

  app.post('/api/events', requireAuth, async (req: AuthRequest, res) => {
    const parsed = eventPayloadSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid event data.' });
      return;
    }
    if (parsed.data.endDate < parsed.data.startDate) {
      res.status(400).json({ error: 'End date cannot be earlier than start date.' });
      return;
    }
    if (!isSafeMediaUrl(parsed.data.imageUrl || '')) {
      res.status(400).json({ error: 'Please provide a valid http(s) poster image URL.' });
      return;
    }

    const city = await db.findCityById(parsed.data.cityId);
    const category = await db.findCategoryById(parsed.data.categoryId);
    if (!city || !category) {
      res.status(400).json({ error: 'Selected city or category does not exist.' });
      return;
    }

    const now = new Date().toISOString();
    const newEvent: EventDoc = {
      id: generateId('evt'),
      title: parsed.data.title,
      cityId: city.id,
      cityName: city.name,
      state: city.state,
      categoryId: category.id,
      categoryName: category.name,
      startDate: parsed.data.startDate,
      endDate: parsed.data.endDate,
      timing: parsed.data.timing,
      venue: parsed.data.venue,
      address: parsed.data.address,
      lat: parsed.data.lat ?? city.lat,
      lng: parsed.data.lng ?? city.lng,
      organizer: parsed.data.organizer,
      entryFee: parsed.data.entryFee || 'Free public entry',
      description: parsed.data.description,
      culturalSignificance: parsed.data.culturalSignificance,
      highlights: parsed.data.highlights.filter(Boolean),
      localCuisine: parsed.data.localCuisine?.filter(Boolean) || [],
      travelTips: parsed.data.travelTips?.filter(Boolean) || [],
      bestTimeToVisit: parsed.data.bestTimeToVisit || '',
      crowdEstimate: parsed.data.crowdEstimate || '',
      dressCode: parsed.data.dressCode || '',
      imageUrl: parsed.data.imageUrl || '',
      imageCaption: parsed.data.imageCaption || `${parsed.data.title} — ${city.name}`,
      visualTheme: parsed.data.visualTheme || 'saffron',
      // Every submitted event starts as pending until an administrator verifies it
      status: 'pending',
      submittedBy: req.user!.id,
      submittedByName: req.user!.name,
      featured: false,
      createdAt: now,
      updatedAt: now,
    };

    await db.createEvent(newEvent);
    res.status(201).json(newEvent);
  });

  app.patch('/api/events/:id', requireAuth, async (req: AuthRequest, res) => {
    const existing = await db.findEventById(req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Event not found.' });
      return;
    }
    const isAdmin = req.user!.role === 'admin';
    const isOwner = existing.submittedBy === req.user!.id;
    if (!isAdmin && !isOwner) {
      res.status(403).json({ error: 'You can only edit your own submitted events.' });
      return;
    }

    const parsed = eventPayloadSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid event data.' });
      return;
    }
    if (parsed.data.endDate < parsed.data.startDate) {
      res.status(400).json({ error: 'End date cannot be earlier than start date.' });
      return;
    }
    if (!isSafeMediaUrl(parsed.data.imageUrl || '')) {
      res.status(400).json({ error: 'Invalid poster image URL.' });
      return;
    }

    const city = await db.findCityById(parsed.data.cityId);
    const category = await db.findCategoryById(parsed.data.categoryId);
    if (!city || !category) {
      res.status(400).json({ error: 'Selected city or category does not exist.' });
      return;
    }

    const updated = await db.updateEvent(existing.id, {
      title: parsed.data.title,
      cityId: city.id,
      cityName: city.name,
      state: city.state,
      categoryId: category.id,
      categoryName: category.name,
      startDate: parsed.data.startDate,
      endDate: parsed.data.endDate,
      timing: parsed.data.timing,
      venue: parsed.data.venue,
      address: parsed.data.address,
      lat: parsed.data.lat ?? city.lat,
      lng: parsed.data.lng ?? city.lng,
      organizer: parsed.data.organizer,
      entryFee: parsed.data.entryFee || 'Free public entry',
      description: parsed.data.description,
      culturalSignificance: parsed.data.culturalSignificance,
      highlights: parsed.data.highlights.filter(Boolean),
      ...(parsed.data.localCuisine ? { localCuisine: parsed.data.localCuisine.filter(Boolean) } : {}),
      ...(parsed.data.travelTips ? { travelTips: parsed.data.travelTips.filter(Boolean) } : {}),
      ...(parsed.data.bestTimeToVisit !== undefined ? { bestTimeToVisit: parsed.data.bestTimeToVisit } : {}),
      ...(parsed.data.crowdEstimate !== undefined ? { crowdEstimate: parsed.data.crowdEstimate } : {}),
      ...(parsed.data.dressCode !== undefined ? { dressCode: parsed.data.dressCode } : {}),
      imageUrl: parsed.data.imageUrl || '',
      imageCaption: parsed.data.imageCaption || existing.imageCaption,
      visualTheme: parsed.data.visualTheme || existing.visualTheme,
      status: isAdmin ? existing.status : 'pending',
    });

    res.json(updated);
  });

  app.post('/api/reports', requireAuth, async (req: AuthRequest, res) => {
    const parsed = reportSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please select a reason for this report.' });
      return;
    }
    const ev = await db.findEventById(parsed.data.eventId);
    if (!ev) {
      res.status(404).json({ error: 'Event not found.' });
      return;
    }
    const now = new Date().toISOString();
    const report = await db.createReport({
      id: generateId('rep'),
      eventId: ev.id,
      eventTitle: ev.title,
      reportedBy: req.user!.id,
      reportedByName: req.user!.name,
      reason: parsed.data.reason,
      details: parsed.data.details || '',
      status: 'open',
      resolutionNote: '',
      createdAt: now,
      updatedAt: now,
    });
    res.status(201).json(report);
  });

  // ---------------- STORIES ROUTES ----------------
  app.get('/api/stories', async (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const cityId = typeof req.query.cityId === 'string' ? req.query.cityId.trim() : '';
    const category = typeof req.query.category === 'string' ? req.query.category.trim() : '';

    const allStories = await db.listStories();
    const filtered = allStories.filter((st) => {
      if (cityId && cityId !== 'all' && st.cityId !== cityId) return false;
      if (category && category !== 'all' && st.category !== category) return false;
      if (q) {
        const text = [st.title, st.subtitle, st.cityName, st.category, st.author, st.excerpt]
          .join(' ')
          .toLowerCase();
        if (!text.includes(q)) return false;
      }
      return true;
    });
    res.json(filtered);
  });

  app.get('/api/stories/:id', async (req, res) => {
    const story = await db.findStoryById(req.params.id);
    if (!story) {
      res.status(404).json({ error: 'Story not found.' });
      return;
    }
    res.json(story);
  });

  app.post('/api/stories', requireAuth, async (req: AuthRequest, res) => {
    const parsed = storyPayloadSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid story submission.' });
      return;
    }
    if (!isSafeMediaUrl(parsed.data.coverImage)) {
      res.status(400).json({ error: 'Please provide a valid http(s) or gallery cover image URL.' });
      return;
    }
    const city = await db.findCityById(parsed.data.cityId);
    if (!city) {
      res.status(400).json({ error: 'Selected city does not exist.' });
      return;
    }

    let linkedEventTitle = '';
    if (parsed.data.linkedEventId) {
      const ev = await db.findEventById(parsed.data.linkedEventId);
      if (ev) linkedEventTitle = ev.title;
    }

    const wordCount = parsed.data.paragraphs.join(' ').split(/\s+/).filter(Boolean).length;
    const readMinutes = Math.max(2, Math.round(wordCount / 180));
    const now = new Date().toISOString();

    const newStory: StoryDoc = {
      id: generateId('sty'),
      title: parsed.data.title,
      subtitle: parsed.data.subtitle || parsed.data.excerpt,
      category: parsed.data.category,
      cityId: city.id,
      cityName: city.name,
      state: city.state,
      linkedEventId: parsed.data.linkedEventId || '',
      linkedEventTitle,
      coverImage: parsed.data.coverImage,
      coverCaption: parsed.data.coverCaption || `${parsed.data.title} — ${city.name}`,
      gallery: [{ url: parsed.data.coverImage, caption: parsed.data.coverCaption || parsed.data.title }],
      author: req.user!.name,
      authorRole: req.user!.organization || `${req.user!.city} Contributor`,
      readTime: `${readMinutes} min read`,
      publishedAt: now.slice(0, 10),
      pullQuote: parsed.data.pullQuote || '',
      excerpt: parsed.data.excerpt,
      paragraphs: parsed.data.paragraphs,
      keyTakeaways: parsed.data.keyTakeaways || [],
      featured: false,
      likes: 1,
      likedBy: [req.user!.id],
      createdBy: req.user!.id,
      createdAt: now,
    };

    await db.createStory(newStory);
    res.status(201).json(newStory);
  });

  app.post('/api/stories/:id/like', requireAuth, async (req: AuthRequest, res) => {
    const updated = await db.toggleStoryLike(req.params.id, req.user!.id);
    if (!updated) {
      res.status(404).json({ error: 'Story not found.' });
      return;
    }
    res.json(updated);
  });

  app.delete('/api/admin/stories/:id', requireAuth, requireRole(['admin']), async (req, res) => {
    const ok = await db.deleteStory(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Story not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // ---------------- ADMIN ROUTES ----------------
  app.get('/api/admin/overview', requireAuth, requireRole(['admin']), async (_req, res) => {
    const [events, stories, users, cities, categories, reports, dbStatus] = await Promise.all([
      db.listEvents(),
      db.listStories(),
      db.listUsers(),
      db.listCities(),
      db.listCategories(),
      db.listReports(),
      db.getStatus(),
    ]);
    res.json({
      stats: {
        approvedEvents: events.filter((e) => e.status === 'approved').length,
        pendingEvents: events.filter((e) => e.status === 'pending').length,
        rejectedEvents: events.filter((e) => e.status === 'rejected').length,
        totalStories: stories.length,
        totalUsers: users.length,
        citiesCount: cities.length,
        categoriesCount: categories.length,
        openReports: reports.filter((r) => r.status === 'open').length,
      },
      database: dbStatus,
    });
  });

  app.get('/api/admin/users', requireAuth, requireRole(['admin']), async (_req, res) => {
    const users = await db.listUsers();
    res.json(users.map(toSafeUser));
  });

  app.patch('/api/admin/users/:id', requireAuth, requireRole(['admin']), async (req: AuthRequest, res) => {
    const schema = z.object({
      role: z.enum(['visitor', 'contributor', 'admin']).optional(),
      active: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid user update.' });
      return;
    }
    const target = await db.findUserById(req.params.id);
    if (!target) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    if (target.id === req.user!.id && parsed.data.active === false) {
      res.status(400).json({ error: 'You cannot deactivate your own admin account.' });
      return;
    }
    const updated = await db.updateUser(target.id, parsed.data);
    if (parsed.data.active === false) {
      await db.deleteSessionsForUser(target.id);
    }
    res.json(updated ? toSafeUser(updated) : null);
  });

  app.post('/api/admin/cities', requireAuth, requireRole(['admin']), async (req, res) => {
    const parsed = citySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid city details.' });
      return;
    }
    if (!isSafeMediaUrl(parsed.data.featuredImage || '')) {
      res.status(400).json({ error: 'Invalid city image URL.' });
      return;
    }
    const city = await db.createCity({
      id: generateId('city'),
      ...parsed.data,
      featuredImage: parsed.data.featuredImage || '',
      createdAt: new Date().toISOString(),
    });
    res.status(201).json(city);
  });

  app.delete('/api/admin/cities/:id', requireAuth, requireRole(['admin']), async (req, res) => {
    const events = await db.listEvents();
    if (events.some((e) => e.cityId === req.params.id)) {
      res.status(409).json({ error: 'Cannot remove a city that still has linked events.' });
      return;
    }
    const removed = await db.deleteCity(req.params.id);
    if (!removed) {
      res.status(404).json({ error: 'City not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/admin/categories', requireAuth, requireRole(['admin']), async (req, res) => {
    const parsed = categorySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid category details.' });
      return;
    }
    const slug = parsed.data.name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/(^-|-$)/g, '');
    const cat = await db.createCategory({
      id: generateId('cat'),
      name: parsed.data.name,
      slug,
      description: parsed.data.description,
      accentHex: parsed.data.accentHex,
      createdAt: new Date().toISOString(),
    });
    res.status(201).json(cat);
  });

  app.delete('/api/admin/categories/:id', requireAuth, requireRole(['admin']), async (req, res) => {
    const events = await db.listEvents();
    if (events.some((e) => e.categoryId === req.params.id)) {
      res.status(409).json({ error: 'Cannot remove a category that still has linked events.' });
      return;
    }
    const removed = await db.deleteCategory(req.params.id);
    if (!removed) {
      res.status(404).json({ error: 'Category not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.patch('/api/admin/events/:id/status', requireAuth, requireRole(['admin']), async (req, res) => {
    const schema = z.object({
      status: z.enum(['approved', 'pending', 'rejected']).optional(),
      rejectionReason: z.string().trim().max(400).optional(),
      featured: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid status update.' });
      return;
    }
    const patch: Partial<EventDoc> = {};
    if (parsed.data.status) patch.status = parsed.data.status as EventStatus;
    if (typeof parsed.data.rejectionReason === 'string') patch.rejectionReason = parsed.data.rejectionReason;
    if (typeof parsed.data.featured === 'boolean') patch.featured = parsed.data.featured;

    const updated = await db.updateEvent(req.params.id, patch);
    if (!updated) {
      res.status(404).json({ error: 'Event not found.' });
      return;
    }
    res.json(updated);
  });

  app.delete('/api/admin/events/:id', requireAuth, requireRole(['admin']), async (req, res) => {
    const ok = await db.deleteEvent(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Event not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/admin/reports', requireAuth, requireRole(['admin']), async (_req, res) => {
    const reports = await db.listReports();
    res.json(reports);
  });

  app.patch('/api/admin/reports/:id', requireAuth, requireRole(['admin']), async (req, res) => {
    const schema = z.object({
      status: z.enum(['open', 'resolved', 'dismissed']),
      resolutionNote: z.string().trim().max(400).optional().default(''),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid report update.' });
      return;
    }
    const updated = await db.updateReport(req.params.id, parsed.data);
    if (!updated) {
      res.status(404).json({ error: 'Report not found.' });
      return;
    }
    res.json(updated);
  });

  app.get('/api/admin/database', requireAuth, requireRole(['admin']), async (_req, res) => {
    const status = await db.getStatus();
    res.json(status);
  });

  // ---------------- REVIEWS ----------------
  app.get('/api/reviews/summary', async (_req, res) => {
    const reviews = await db.listReviews();
    const summary: Record<string, { average: number; count: number }> = {};
    const buckets = new Map<string, { sum: number; count: number }>();
    for (const r of reviews) {
      const curr = buckets.get(r.eventId) || { sum: 0, count: 0 };
      buckets.set(r.eventId, { sum: curr.sum + r.rating, count: curr.count + 1 });
    }
    buckets.forEach((v, k) => {
      summary[k] = {
        average: Number((v.sum / v.count).toFixed(1)),
        count: v.count,
      };
    });
    res.json(summary);
  });

  app.get('/api/events/:id/reviews', async (req, res) => {
    const reviews = await db.listReviews(req.params.id);
    res.json(reviews);
  });

  app.post('/api/events/:id/reviews', requireAuth, async (req: AuthRequest, res) => {
    const ev = await db.findEventById(req.params.id);
    if (!ev) {
      res.status(404).json({ error: 'Festival not found.' });
      return;
    }
    const parsed = reviewSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid review details.' });
      return;
    }
    const review = await db.createReview({
      id: generateId('rev'),
      eventId: ev.id,
      userId: req.user!.id,
      userName: req.user!.name,
      userCity: req.user!.city,
      rating: parsed.data.rating,
      bestTip: parsed.data.bestTip,
      comment: parsed.data.comment,
      createdAt: new Date().toISOString(),
    });
    res.status(201).json(review);
  });

  app.delete('/api/reviews/:id', requireAuth, async (req: AuthRequest, res) => {
    const existing = await db.findReviewById(req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Review not found.' });
      return;
    }
    if (existing.userId !== req.user!.id && req.user!.role !== 'admin') {
      res.status(403).json({ error: 'You can only remove your own review.' });
      return;
    }
    await db.deleteReview(existing.id);
    res.json({ ok: true });
  });

  // Fallback for unknown API routes
  app.use('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  return app;
}

// Local development entry point. Vercel imports createApp() from api/[...path].ts.
async function startServer() {
  const app = await createApp();
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`Utsav Darshan server listening on http://localhost:${port}`);
  });
}

if (process.env.VERCEL !== '1') {
  startServer().catch((err) => {
    console.error('Failed to start Utsav Darshan server:', err);
    process.exit(1);
  });
}
