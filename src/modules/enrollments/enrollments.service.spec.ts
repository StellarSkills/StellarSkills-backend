import { Test, TestingModule } from '@nestjs/testing';
import { HttpException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { EnrollmentsService } from './enrollments.service';
import { FraudDetectionService } from './fraud-detection.service';
import { PrismaService } from '../../common/prisma/prisma.service';
import { NotificationsService } from '../notifications/notifications.service';
import { InvoicesService } from '../invoices/invoices.service';
import { ReferralsService } from '../referrals/referrals.service';
import { DripScheduleService } from '../lessons/drip-schedule.service';
import { StellarService } from '../../common/stellar/stellar.service';
import { AnalyticsService } from '../analytics/analytics.service';
import { CheckoutQuoteService } from '../billing/checkout-quote.service';
import { CourseStatus, FraudFlagStatus, FraudRiskLevel } from '@prisma/client';

describe('EnrollmentsService - Fraud HOLD handling', () => {
  let service: EnrollmentsService;
  let fraudDetection: FraudDetectionService;
  let prisma: PrismaService;

  const mockPrisma = {
    enrollment: {
      findUnique: jest.fn(),
      create: jest.fn(),
      findMany: jest.fn(),
    },
    coursePrerequisite: {
      findMany: jest.fn().mockResolvedValue([]),
    },
    course: {
      findUnique: jest.fn(),
      update: jest.fn(),
    },
    user: { findUnique: jest.fn().mockResolvedValue(null) },
    payment: {
      findUnique: jest.fn().mockResolvedValue(null),
      create: jest.fn().mockResolvedValue({ id: 'payment-1' }),
    },
    enrollmentFraudFlag: {
      create: jest.fn(),
      findMany: jest.fn(),
      findUnique: jest.fn(),
      count: jest.fn(),
    },
    $transaction: jest.fn(),
  };

  const mockStellar = {
    getTransactionStatus: jest.fn().mockResolvedValue({ successful: true, status: 'SUCCESS' }),
    getContractId: jest.fn().mockReturnValue('contract-1'),
    verifyEnrollmentTransaction: jest.fn(),
  };

  const mockCheckoutQuotes = {
    getUsableQuote: jest.fn(),
    consumeWithinTransaction: jest.fn().mockResolvedValue(undefined),
  };

  const mockNotifications = {
    notifyUser: jest.fn().mockResolvedValue({}),
  };

  const mockInvoices = {
    generateInvoice: jest.fn().mockResolvedValue({}),
    generateForEnrollment: jest.fn().mockResolvedValue({}),
  };

  const mockReferrals = {
    processReward: jest.fn().mockResolvedValue({}),
    trackConversion: jest.fn().mockResolvedValue({}),
  };

  const mockDripSchedule = {
    calculateAndSyncUnlockSchedule: jest.fn().mockResolvedValue({}),
  };
  const mockAnalytics = { trackEvent: jest.fn().mockResolvedValue({}) };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        EnrollmentsService,
        FraudDetectionService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: NotificationsService, useValue: mockNotifications },
        { provide: InvoicesService, useValue: mockInvoices },
        { provide: ReferralsService, useValue: mockReferrals },
        { provide: DripScheduleService, useValue: mockDripSchedule },
        { provide: StellarService, useValue: mockStellar },
        { provide: AnalyticsService, useValue: mockAnalytics },
        { provide: CheckoutQuoteService, useValue: mockCheckoutQuotes },
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((key: string, defaultValue?: any) => defaultValue),
          },
        },
      ],
    }).compile();

    service = module.get<EnrollmentsService>(EnrollmentsService);
    fraudDetection = module.get<FraudDetectionService>(FraudDetectionService);
    prisma = module.get<PrismaService>(PrismaService);
    jest.clearAllMocks();
    mockCheckoutQuotes.getUsableQuote.mockResolvedValue({
      quoteId: 'quote-1',
      total: 100,
      listPrice: 100,
      coupon: null,
      referralReward: null,
      taxRegion: null,
      taxRatePercent: 0,
      taxAmount: 0,
    });
    mockStellar.verifyEnrollmentTransaction.mockImplementation(
      async (_txHash, _contractId, studentAddress, courseId, amountPaid) => ({
        studentAddress,
        courseId,
        amountPaid,
      }),
    );
  });

  it('persists a HELD fraud flag and throws 423 when an enrollment is blocked by fraud check', async () => {
    mockPrisma.enrollment.findUnique.mockResolvedValue(null);
    // checkPrerequisites() requires the target course to exist
    mockPrisma.course.findUnique.mockResolvedValue({ id: 'course-1', title: 'Course 1', status: CourseStatus.ACTIVE });
    mockPrisma.user.findUnique.mockResolvedValue({ id: 'student-1', stellarAddress: 'G-STUDENT' });
    mockCheckoutQuotes.getUsableQuote.mockResolvedValue({
      quoteId: 'quote-1',
      total: 500,
      listPrice: 500,
      coupon: null,
      referralReward: null,
      taxRegion: null,
      taxRatePercent: 0,
      taxAmount: 0,
    });
    mockStellar.verifyEnrollmentTransaction.mockResolvedValue({
      amountPaid: 500,
      studentAddress: 'G-STUDENT',
      courseId: 'course-1',
    });
    mockPrisma.coursePrerequisite.findMany.mockResolvedValue([]);

    const heldFlagId = 'flag-held-uuid-1';
    jest.spyOn(fraudDetection, 'processFraudCheck').mockResolvedValue({
      action: 'HOLD',
      score: 95,
      riskLevel: FraudRiskLevel.CRITICAL,
      reasons: ['HIGH_DAILY_VOLUME', 'HIGH_AMOUNT_ANOMALY'],
      flagId: heldFlagId,
    });

    let error: any;
    try {
      await service.create('student-1', 'course-1', 'fake-tx-hash', 'quote-1');
    } catch (err) {
      error = err;
    }

    expect(error).toBeInstanceOf(HttpException);
    expect(error.getStatus()).toBe(423);
    expect(error.getResponse()).toEqual(
      expect.objectContaining({
        statusCode: 423,
        error: 'Enrollment Locked',
        riskScore: 95,
        flagId: heldFlagId,
      }),
    );
    expect(fraudDetection.processFraudCheck).toHaveBeenCalledWith(
      null,
      'student-1',
      'course-1',
      500,
    );
    expect(mockPrisma.enrollment.create).not.toHaveBeenCalled();
  });

  it('records an enrollment analytics event after creating the enrollment', async () => {
    mockPrisma.course.findUnique.mockResolvedValue({
        id: 'course-1',
        title: 'Course 1',
        status: CourseStatus.ACTIVE,
        platformFeePercent: 20,
        price: 100,
        instructorAddress: 'instructor-address',
      });
    mockPrisma.user.findUnique.mockResolvedValue({ id: 'student-1', stellarAddress: 'G-STUDENT' });
    mockPrisma.enrollment.findUnique.mockResolvedValue(null);
    mockPrisma.coursePrerequisite.findMany.mockResolvedValue([]);
    mockPrisma.enrollment.create.mockResolvedValue({
      id: 'enrollment-1',
      studentId: 'student-1',
      courseId: 'course-1',
      course: { title: 'Course 1', instructorAddress: 'instructor-address' },
      student: {},
    });
    mockPrisma.course.update.mockResolvedValue({});
    mockStellar.getTransactionStatus.mockResolvedValue({
      successful: true,
      status: 'SUCCESS',
    });
    mockStellar.verifyEnrollmentTransaction.mockResolvedValue({
      amountPaid: 100,
      studentAddress: 'G-STUDENT',
      courseId: 'course-1',
    });
    jest.spyOn(fraudDetection, 'processFraudCheck').mockResolvedValue({
      action: 'ALLOW',
      score: 0,
      riskLevel: FraudRiskLevel.LOW,
      reasons: [],
    });
    mockPrisma.$transaction.mockImplementation(async (callback) =>
      callback({
        payment: { create: jest.fn().mockResolvedValue({ id: 'payment-1' }) },
        enrollment: {
          create: jest.fn().mockResolvedValue({
            id: 'enrollment-1',
            studentId: 'student-1',
            courseId: 'course-1',
            course: { title: 'Course 1', instructorAddress: 'instructor-address' },
            student: {},
          }),
        },
        course: { update: jest.fn().mockResolvedValue({}) },
      }),
    );
    jest.spyOn(service, 'runPostEnrollmentSteps').mockResolvedValue(undefined);

    await service.create('student-1', 'course-1', 'tx-1', 'quote-1');

    expect(mockAnalytics.trackEvent).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: 'enrollment_created',
        properties: expect.objectContaining({
          enrollmentId: 'enrollment-1',
          courseId: 'course-1',
        }),
      }),
      { userId: 'student-1', source: 'server' },
    );
  });

  it('allows querying HELD fraud flags even when no enrollment exists', async () => {
    const heldFlag = {
      id: 'flag-held-uuid-1',
      enrollmentId: null,
      studentId: 'student-1',
      blockedCourseId: 'course-1',
      blockedAmountPaid: 500,
      riskScore: 95,
      riskLevel: FraudRiskLevel.CRITICAL,
      reasons: ['HIGH_DAILY_VOLUME'],
      status: FraudFlagStatus.HELD,
      enrollment: null,
      student: { id: 'student-1', name: 'John Doe', email: 'john@example.com' },
      reviewedBy: null,
    };

    mockPrisma.$transaction.mockResolvedValue([[heldFlag], 1]);

    const result = await fraudDetection.getFraudReviewQueue({
      status: FraudFlagStatus.HELD,
    });

    expect(result.data).toHaveLength(1);
    expect(result.data[0].status).toBe(FraudFlagStatus.HELD);
    expect(result.data[0].enrollment).toBeNull();
    expect(result.data[0].blockedCourseId).toBe('course-1');
  });
});
